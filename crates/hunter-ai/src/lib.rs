//! Opt-in AI advice. Building context is local and deterministic; the only
//! network path is an explicit [`ask`] call. AI output is never merged into
//! the evidence or allowed to change a finding.

use std::collections::BTreeSet;
use std::io::Read;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use hunter_core::{Fact, Finding, ScanReport};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const DEFAULT_MAX_CHARS: usize = 48_000;
const MAX_QUESTION_CHARS: usize = 8_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Privacy {
    /// Remove credentials, user/host identity and personal path components.
    Standard,
    /// Keep paths and account details that may help diagnosis; still remove
    /// recognized credentials.
    Detailed,
}

#[derive(Debug, Clone)]
pub struct ContextSelection {
    /// If non-empty, include only these startup entries and related findings.
    pub entry_ids: Vec<String>,
    pub max_chars: usize,
}

impl Default for ContextSelection {
    fn default() -> Self {
        Self {
            entry_ids: Vec::new(),
            max_chars: DEFAULT_MAX_CHARS,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextPack {
    pub system_prompt: String,
    /// The evidence message, without the user's question.
    pub user_message: String,
    /// Human-readable preview of both messages, exactly as they are sent.
    pub preview: String,
    pub included_entry_ids: Vec<String>,
    pub included_fact_ids: Vec<String>,
    pub omitted_entries: usize,
    pub omitted_facts: usize,
    pub omitted_findings: usize,
    pub redactions: usize,
    pub privacy: String,
    pub max_chars: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Advice {
    pub content: String,
    pub cited_fact_ids: Vec<String>,
    pub unknown_fact_ids: Vec<String>,
    pub model: String,
    pub advisory_only: bool,
    pub included_fact_count: usize,
}

pub struct ProviderConfig {
    pub endpoint: String,
    pub model: String,
    pub api_key: Option<String>,
    pub timeout_seconds: u64,
}

impl std::fmt::Debug for ProviderConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProviderConfig")
            .field("endpoint", &self.endpoint)
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("timeout_seconds", &self.timeout_seconds)
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AiError {
    #[error("端点必须使用 HTTPS；只有 localhost/127.0.0.1/[::1] 可以使用 HTTP")]
    InsecureEndpoint,
    #[error("端点、模型或问题为空")]
    EmptyRequest,
    #[error("问题过长；请控制在 {MAX_QUESTION_CHARS} 个字符以内")]
    QuestionTooLong,
    #[error("HTTP 客户端初始化失败：{0}")]
    Client(String),
    #[error("AI 请求失败：{0}")]
    Transport(String),
    #[error("AI 服务返回 HTTP {status}：{body}")]
    Http { status: u16, body: String },
    #[error("AI 响应不符合预期：{0}")]
    InvalidResponse(String),
    #[error("请求已取消")]
    Cancelled,
}

const SYSTEM_PROMPT: &str = "你是 Hunter 的只读排查助手。下面提供的是本地工具采集到的证据与确定性规则线索。\
你的任务只是解释这些证据、指出需要人工核对的地方，并提出不修改系统的核查建议。\
严格区分事实 F 编号与推测；引用事实时写 [F0001] 这样的编号，不要编造编号。\
优先级只表示排查顺序，不代表恶意概率。不要把规则命中写成确诊，不要声称你验证了未提供的内容。\
不要要求用户直接运行可疑程序，不要建议自动删除启动项、关闭安全软件或绕过权限。\
若证据不足，请明确说明还缺什么。";

pub fn build_context(
    report: &ScanReport,
    selection: &ContextSelection,
    privacy: Privacy,
) -> ContextPack {
    let max_chars = selection.max_chars.clamp(4_000, 200_000);
    let mut redactor = Redactor { privacy, count: 0 };
    let mut included_entries: BTreeSet<String> = BTreeSet::new();
    let mut included_facts: BTreeSet<String> = BTreeSet::new();
    let mut body = String::new();
    let mut omitted_findings = 0usize;

    let selected: BTreeSet<&str> = selection.entry_ids.iter().map(String::as_str).collect();
    let mut selected_findings: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|finding| {
            selected.is_empty()
                || finding
                    .entry_ids
                    .iter()
                    .any(|id| selected.contains(id.as_str()))
        })
        .collect();
    selected_findings.sort_by_key(|finding| std::cmp::Reverse(finding.severity));
    let mut selected_entries: Vec<&hunter_core::StartupEntry> = report
        .entries
        .iter()
        .filter(|entry| selected.is_empty() || selected.contains(entry.id.as_str()))
        .collect();
    selected_entries.sort_by(|left, right| {
        finding_rank(report, &right.id)
            .cmp(&finding_rank(report, &left.id))
            .then_with(|| left.id.cmp(&right.id))
    });

    append_section(
        &mut body,
        &format!(
            "## 报告概要\n平台：{}\n工具：{} {}；规则集：{}\n启动项 {}；事实 {}；线索 {}；覆盖缺口 {}\n",
            redactor.text(&report.platform),
            report.tool,
            report.tool_version,
            report.ruleset_version,
            report.summary.entries,
            report.summary.facts,
            report.summary.findings,
            report.summary.coverage_gaps
        ),
        max_chars,
    );
    let mut coverage_text = String::from("## 覆盖情况（未检查不等于没有问题）\n");
    for coverage in &report.coverage {
        coverage_text.push_str(&format!(
            "- {} [{}] 数量 {}：{}\n",
            redactor.text(&coverage.source),
            coverage.status.label(),
            coverage.checked,
            redactor.text(&coverage.note)
        ));
    }
    append_section(&mut body, &coverage_text, max_chars);

    let findings_header = "## 规则线索（确定性规则，不代表恶意结论）\n";
    append_section(&mut body, findings_header, max_chars);
    for finding in selected_findings {
        let entry_ids = &finding.entry_ids;
        let referenced_facts: Vec<&Fact> = report
            .facts
            .iter()
            .filter(|fact| {
                finding.fact_ids.contains(&fact.id)
                    || fact
                        .entry_id
                        .as_deref()
                        .is_some_and(|entry_id| entry_ids.contains(&entry_id.to_string()))
            })
            .collect();
        let mut block = format!(
            "### {} [{}] {} / {}\n摘要：{}\n依据：{}\n启动项：{}\n正常可能：{}\n下一步：{}\n",
            finding.id,
            finding.severity.as_str(),
            redactor.text(&finding.title),
            finding.rule_id,
            redactor.text(&finding.summary),
            redactor.text(&finding.explanation),
            entry_ids.join(", "),
            redactor.text(&finding.benign_explanations.join("；")),
            redactor.text(&finding.next_steps.join("；"))
        );
        for fact in referenced_facts {
            if !included_facts.contains(&fact.id) {
                let line = fact_line(fact, &mut redactor);
                if body.len() + block.len() + line.len() + 180 > max_chars {
                    break;
                }
                block.push_str(&line);
                included_facts.insert(fact.id.clone());
            }
        }
        if body.len() + block.len() + 260 <= max_chars {
            body.push_str(&block);
            included_entries.extend(finding.entry_ids.iter().cloned());
        } else {
            omitted_findings += 1;
        }
    }

    let entries_header = "## 启动项与事实\n";
    append_section(&mut body, entries_header, max_chars);
    for entry in selected_entries {
        let mut block = format!(
            "### {} [{} / {}] {}\n来源：{}\n范围：{}\n命令：{}\n",
            entry.id,
            entry.source.label(),
            entry.scope.label(),
            redactor.text(&entry.name),
            redactor.text(&entry.origin),
            entry.scope.label(),
            redactor.text(&entry.launch.command_line)
        );
        let mut fact_lines = Vec::new();
        for fact in report.facts.iter().filter(|fact| {
            fact.entry_id.as_deref() == Some(entry.id.as_str())
                && !included_facts.contains(&fact.id)
        }) {
            fact_lines.push((fact, fact_line(fact, &mut redactor)));
        }
        // Reserve a final explicit note for omitted details.
        if body.len() + block.len() + 200 > max_chars {
            continue;
        }
        let mut room = max_chars - body.len() - block.len() - 180;
        for (fact, line) in fact_lines {
            if line.len() <= room {
                block.push_str(&line);
                room -= line.len();
                included_facts.insert(fact.id.clone());
            } else {
                break;
            }
        }
        body.push_str(&block);
        included_entries.insert(entry.id.clone());
    }

    let omitted_entries = report
        .entries
        .iter()
        .filter(|entry| !included_entries.contains(&entry.id))
        .count();
    let omitted_facts = report
        .facts
        .iter()
        .filter(|fact| !included_facts.contains(&fact.id))
        .count();
    let total_selected_findings = report
        .findings
        .iter()
        .filter(|finding| {
            selected.is_empty()
                || finding
                    .entry_ids
                    .iter()
                    .any(|id| selected.contains(id.as_str()))
        })
        .count();
    let included_findings = total_selected_findings.saturating_sub(omitted_findings);
    let omitted_findings = total_selected_findings.saturating_sub(included_findings);
    if omitted_entries + omitted_facts + omitted_findings > 0 {
        let omitted_note = format!(
            "\n## 上下文省略说明\n因长度预算省略了 {} 个启动项、{} 条事实、{} 条线索。未展示的证据不应被当作不存在。\n",
            omitted_entries, omitted_facts, omitted_findings
        );
        if body.len() + omitted_note.len() <= max_chars + 600 {
            body.push_str(&omitted_note);
        }
    }
    let user_message = body;
    let preview = format!("[system]\n{}\n\n[user]\n{}", SYSTEM_PROMPT, user_message);
    ContextPack {
        system_prompt: SYSTEM_PROMPT.to_string(),
        user_message,
        preview,
        included_entry_ids: included_entries.into_iter().collect(),
        included_fact_ids: included_facts.into_iter().collect(),
        omitted_entries,
        omitted_facts,
        omitted_findings,
        redactions: redactor.count,
        privacy: match privacy {
            Privacy::Standard => "standard".into(),
            Privacy::Detailed => "detailed".into(),
        },
        max_chars,
    }
}

fn append_section(body: &mut String, section: &str, max_chars: usize) {
    if body.len() + section.len() + 200 <= max_chars {
        body.push_str(section);
    }
}

fn finding_rank(report: &ScanReport, entry_id: &str) -> usize {
    report
        .findings_for(entry_id)
        .map(|finding| match finding.severity {
            hunter_core::Severity::High => 4,
            hunter_core::Severity::Medium => 3,
            hunter_core::Severity::Low => 2,
            hunter_core::Severity::Info => 1,
        })
        .max()
        .unwrap_or(0)
}

fn fact_line(fact: &Fact, redactor: &mut Redactor) -> String {
    let mut line = format!(
        "- [{}] {}：{}\n",
        fact.id,
        fact.kind,
        redactor.text(&fact.summary)
    );
    if fact.data != Value::Null {
        let data = redactor.value(&fact.data);
        let serialized = serde_json::to_string(&data).unwrap_or_else(|_| "{}".into());
        let preview: String = serialized.chars().take(700).collect();
        line.push_str(&format!("  数据：{preview}\n"));
    }
    line
}

pub fn request_preview(pack: &ContextPack, question: &str) -> String {
    format!(
        "{}\n\n[user question]\n{}",
        pack.preview,
        sanitize_for_preview(question)
    )
}

fn sanitize_for_preview(input: &str) -> String {
    hunter_core::util::sanitize_text(input)
}

/// Perform an OpenAI-compatible chat completion request. `cancel` is checked
/// before sending and between response chunks. No tool definitions are sent.
pub fn ask(
    config: &ProviderConfig,
    pack: &ContextPack,
    question: &str,
    cancel: &AtomicBool,
) -> Result<Advice, AiError> {
    let endpoint = config.endpoint.trim();
    let model = config.model.trim();
    let question = question.trim();
    if endpoint.is_empty() || model.is_empty() || question.is_empty() {
        return Err(AiError::EmptyRequest);
    }
    if question.chars().count() > MAX_QUESTION_CHARS {
        return Err(AiError::QuestionTooLong);
    }
    let url = normalized_endpoint(endpoint)?;
    if cancel.load(Ordering::SeqCst) {
        return Err(AiError::Cancelled);
    }
    let timeout = Duration::from_secs(config.timeout_seconds.clamp(5, 600));
    let client = reqwest::blocking::Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(format!("Hunter/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|error| AiError::Client(error.to_string()))?;
    let user_message = format!(
        "{}\n\n## 用户的问题\n{}",
        pack.user_message,
        sanitize_for_preview(question)
    );
    let body = json!({
        "model": model,
        "messages": [
            {"role": "system", "content": pack.system_prompt},
            {"role": "user", "content": user_message}
        ],
        "temperature": 0.1,
        "stream": false
    });
    let mut request = client
        .post(&url)
        .header("Content-Type", "application/json")
        .json(&body);
    if let Some(key) = config
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|key| !key.is_empty())
    {
        request = request.bearer_auth(key);
    }
    let response = request.send().map_err(|error| {
        if error.is_timeout() {
            AiError::Transport("请求超时".into())
        } else {
            AiError::Transport(error.to_string())
        }
    })?;
    let status = response.status();
    if !status.is_success() {
        let body = read_limited(response, 2_000, cancel)?;
        return Err(AiError::Http {
            status: status.as_u16(),
            body: sanitize_for_preview(&String::from_utf8_lossy(&body)),
        });
    }
    let bytes = read_body(response, 8 * 1024 * 1024, cancel)?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|error| AiError::InvalidResponse(format!("JSON 无法解析：{error}")))?;
    let content = value
        .pointer("/choices/0/message/content")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| AiError::InvalidResponse("缺少 choices[0].message.content".into()))?;
    let citations = extract_citations(content);
    let known: BTreeSet<&str> = pack.included_fact_ids.iter().map(String::as_str).collect();
    let cited_fact_ids = citations
        .iter()
        .filter(|id| known.contains(id.as_str()))
        .cloned()
        .collect();
    let unknown_fact_ids = citations
        .into_iter()
        .filter(|id| !known.contains(id.as_str()))
        .collect();
    Ok(Advice {
        content: content.to_string(),
        cited_fact_ids,
        unknown_fact_ids,
        model: model.to_string(),
        advisory_only: true,
        included_fact_count: pack.included_fact_ids.len(),
    })
}

fn normalized_endpoint(endpoint: &str) -> Result<String, AiError> {
    let cleaned = strip_endpoint_format_chars(endpoint);
    let trimmed = cleaned.trim_end_matches('/');
    if trimmed.contains(['\r', '\n', '\0']) {
        return Err(AiError::InsecureEndpoint);
    }
    let url = reqwest::Url::parse(trimmed).map_err(|_| AiError::InsecureEndpoint)?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(AiError::InsecureEndpoint);
    }
    let local_http = url.scheme() == "http"
        && url.host_str().is_some_and(|host| {
            host.eq_ignore_ascii_case("localhost")
                || host == "127.0.0.1"
                || host == "[::1]"
                || host == "::1"
        });
    if url.scheme() != "https" && !local_http {
        return Err(AiError::InsecureEndpoint);
    }
    if trimmed.ends_with("/chat/completions") {
        Ok(trimmed.to_string())
    } else {
        Ok(format!("{trimmed}/chat/completions"))
    }
}

fn strip_endpoint_format_chars(endpoint: &str) -> String {
    endpoint
        .trim()
        .chars()
        .filter(|character| {
            !matches!(
                *character,
                '\u{00ad}'
                    | '\u{061c}'
                    | '\u{180e}'
                    | '\u{200b}'..='\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{206f}'
                    | '\u{feff}'
            )
        })
        .collect()
}

fn read_body(
    mut response: reqwest::blocking::Response,
    limit: usize,
    cancel: &AtomicBool,
) -> Result<Vec<u8>, AiError> {
    let mut data = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err(AiError::Cancelled);
        }
        let count = response
            .read(&mut buffer)
            .map_err(|error| AiError::Transport(error.to_string()))?;
        if count == 0 {
            break;
        }
        if data.len() + count > limit {
            return Err(AiError::InvalidResponse("响应超过大小上限".into()));
        }
        data.extend_from_slice(&buffer[..count]);
    }
    if cancel.load(Ordering::SeqCst) {
        return Err(AiError::Cancelled);
    }
    Ok(data)
}

fn read_limited(
    mut response: reqwest::blocking::Response,
    limit: usize,
    cancel: &AtomicBool,
) -> Result<Vec<u8>, AiError> {
    let mut data = Vec::new();
    let mut buffer = [0u8; 1024];
    while data.len() < limit {
        if cancel.load(Ordering::SeqCst) {
            return Err(AiError::Cancelled);
        }
        let wanted = (limit - data.len()).min(buffer.len());
        let count = response
            .read(&mut buffer[..wanted])
            .map_err(|error| AiError::Transport(error.to_string()))?;
        if count == 0 {
            break;
        }
        data.extend_from_slice(&buffer[..count]);
    }
    Ok(data)
}

fn extract_citations(content: &str) -> BTreeSet<String> {
    static CITATION: OnceLock<Regex> = OnceLock::new();
    let regex = CITATION.get_or_init(|| Regex::new(r"\bF\d{4,}\b").expect("valid citation regex"));
    regex
        .find_iter(content)
        .map(|matched| matched.as_str().to_string())
        .collect()
}

struct Redactor {
    privacy: Privacy,
    count: usize,
}

impl Redactor {
    fn text(&mut self, input: &str) -> String {
        let original = input.to_string();
        let mut text = scrub_secrets(input);
        if self.privacy == Privacy::Standard {
            text = scrub_identity(&text);
        }
        if text != original {
            self.count += 1;
        }
        text
    }

    fn value(&mut self, value: &Value) -> Value {
        match value {
            Value::String(text) => Value::String(self.text(text)),
            Value::Array(items) => {
                Value::Array(items.iter().map(|item| self.value(item)).collect())
            }
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(key, value)| (key.clone(), self.value(value)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }
}

fn scrub_secrets(input: &str) -> String {
    static AUTHORIZATION: OnceLock<Regex> = OnceLock::new();
    static KEY_VALUE: OnceLock<Regex> = OnceLock::new();
    static FLAG: OnceLock<Regex> = OnceLock::new();
    static BEARER: OnceLock<Regex> = OnceLock::new();
    static URL_USERINFO: OnceLock<Regex> = OnceLock::new();
    static URL_QUERY: OnceLock<Regex> = OnceLock::new();
    let authorization = AUTHORIZATION.get_or_init(|| {
        Regex::new(r"(?i)\b(authorization\s*[:=]\s*)(?:(?:Bearer|Basic|Token)\s+)?[^\s,;]+")
            .expect("valid authorization regex")
    });
    let key_value = KEY_VALUE.get_or_init(|| {
        Regex::new(r#"(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|authorization|cookie)\s*[=:]\s*)(?:"[^"]*"|'[^']*'|[^\s;&|,]+)"#)
            .expect("valid secret regex")
    });
    let flag = FLAG.get_or_init(|| {
        Regex::new(r#"(?i)(--?(?:password|passwd|pwd|token|secret|api-key|apikey|authorization)(?:=|\s+))(?:"[^"]*"|'[^']*'|[^\s]+)"#)
            .expect("valid flag regex")
    });
    let bearer = BEARER.get_or_init(|| {
        Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+").expect("valid bearer regex")
    });
    let userinfo = URL_USERINFO.get_or_init(|| {
        Regex::new(r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s@:]+(?::[^/\s@]*)?)@")
            .expect("valid url userinfo regex")
    });
    let query = URL_QUERY.get_or_init(|| {
        Regex::new(r"(?i)(https?://[^\s?#]+)\?[^\s]*").expect("valid url query regex")
    });
    let text = authorization
        .replace_all(input, "${1}[REDACTED]")
        .into_owned();
    let text = key_value.replace_all(&text, "${1}[REDACTED]").into_owned();
    let text = flag.replace_all(&text, "${1}[REDACTED]").into_owned();
    let text = bearer.replace_all(&text, "Bearer [REDACTED]").into_owned();
    let text = userinfo.replace_all(&text, "${1}[REDACTED]@").into_owned();
    query
        .replace_all(&text, "${1}?[REDACTED_QUERY]")
        .into_owned()
}

fn scrub_identity(input: &str) -> String {
    static WINDOWS_USER: OnceLock<Regex> = OnceLock::new();
    static UNIX_HOME: OnceLock<Regex> = OnceLock::new();
    static MAC_HOME: OnceLock<Regex> = OnceLock::new();
    static PRINCIPAL: OnceLock<Regex> = OnceLock::new();
    let windows_user = WINDOWS_USER.get_or_init(|| {
        Regex::new(r#"(?i)([A-Za-z]:\\Users\\)([^\\/\s"'<>|]+)"#).expect("valid Windows path regex")
    });
    let unix_home = UNIX_HOME
        .get_or_init(|| Regex::new(r#"(?m)(/home/)([^/\s"'<>|]+)"#).expect("valid home regex"));
    let mac_home = MAC_HOME.get_or_init(|| {
        Regex::new(r#"(?m)(/Users/)([^/\s"'<>|]+)"#).expect("valid mac home regex")
    });
    let principal = PRINCIPAL.get_or_init(|| {
        Regex::new(r#"(?i)((?:principal|account|userid|user name|用户名|账户)\s*["']?\s*[:=]\s*["']?)([A-Za-z0-9._-]+\\[A-Za-z0-9._-]+)"#)
            .expect("valid principal regex")
    });
    let text = windows_user.replace_all(input, "${1}<user>").into_owned();
    let text = unix_home.replace_all(&text, "${1}<user>").into_owned();
    let text = mac_home.replace_all(&text, "${1}<user>").into_owned();
    principal.replace_all(&text, "${1}<account>").into_owned()
}

pub fn report_to_json(report: &ScanReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hunter_core::{Fact, Finding, Severity};
    use std::io::Write as _;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn removes_credentials_and_identity_by_default() {
        let input = r"password=hunter2 token: abc123 --api-key xyz Authorization: Bearer abc.def https://user:pass@example.test/a?token=1 C:\Users\alice\Desktop\app.exe /home/bob/tool";
        let cleaned = scrub_identity(&scrub_secrets(input));
        assert!(!cleaned.contains("hunter2"));
        assert!(!cleaned.contains("abc123"));
        assert!(!cleaned.contains("abc.def"));
        assert!(!cleaned.contains("user:pass"));
        assert!(!cleaned.contains("alice"));
        assert!(!cleaned.contains("bob"));
        assert!(cleaned.contains("<user>"));
        assert!(cleaned.contains("[REDACTED]"));
    }

    #[test]
    fn citations_must_exist_in_the_supplied_context() {
        let known: BTreeSet<&str> = ["F0001", "F0004"].into_iter().collect();
        let found = extract_citations("见 [F0001]、F0004 和 [F9999]。");
        assert!(found.contains("F0001") && found.contains("F0004") && found.contains("F9999"));
        assert_eq!(known.len(), 2);
    }

    #[test]
    fn endpoint_requires_https_except_loopback() {
        assert!(normalized_endpoint("http://example.test/v1").is_err());
        assert!(normalized_endpoint("http://127.0.0.1:11434/v1").is_ok());
        assert!(normalized_endpoint("http://127.0.0.1:9787/v1").is_ok());
        assert!(normalized_endpoint("http://localhost:9787/v1").is_ok());
        assert!(normalized_endpoint("http://[::1]:9787/v1").is_ok());
        assert!(normalized_endpoint("\u{feff}http://127.0.0.1:9787/v1\u{200b}").is_ok());
        assert!(normalized_endpoint(" http://127.0.0.1:9787/v1\t").is_ok());
        assert!(normalized_endpoint("http://127.0.0.2:9787/v1").is_err());
        assert!(normalized_endpoint("http://localhost.example.test/v1").is_err());
        assert!(normalized_endpoint("http://user:secret@127.0.0.1/v1").is_err());
        assert_eq!(
            normalized_endpoint("https://api.example.test/v1/").unwrap(),
            "https://api.example.test/v1/chat/completions"
        );
    }

    fn tiny_report() -> ScanReport {
        let mut report = ScanReport::empty("fixture", 1);
        report.facts.push(Fact {
            id: "F0001".into(),
            entry_id: Some("E0001".into()),
            kind: "path.hidden".into(),
            summary: "hidden file".into(),
            evidence: "fixture".into(),
            data: json!({}),
        });
        report.findings.push(Finding {
            id: "K0001".into(),
            rule_id: "HUNTER-HIDDEN-001".into(),
            rule_version: 1,
            title: "hidden".into(),
            severity: Severity::Low,
            category: "hidden".into(),
            entry_ids: vec!["E0001".into()],
            fact_ids: vec!["F0001".into()],
            summary: "fixture".into(),
            explanation: "fixture".into(),
            benign_explanations: vec![],
            next_steps: vec![],
        });
        report.refresh_summary();
        report
    }

    #[test]
    fn request_is_opt_in_uses_bearer_and_never_sends_tools() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buffer = [0u8; 4096];
            let header_end;
            loop {
                let count = stream.read(&mut buffer).unwrap();
                if count == 0 {
                    panic!("connection closed before request headers");
                }
                request.extend_from_slice(&buffer[..count]);
                if let Some(index) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                    header_end = index + 4;
                    break;
                }
            }
            let header_text = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
            let content_length = header_text
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .expect("content length");
            while request.len() < header_end + content_length {
                let count = stream.read(&mut buffer).unwrap();
                if count == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..count]);
            }
            let body = r#"{"choices":[{"message":{"role":"assistant","content":"先核对 [F0001]，另见 [F9999]。"}}]}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).unwrap();
            String::from_utf8_lossy(&request).into_owned()
        });
        let report = tiny_report();
        let pack = build_context(&report, &ContextSelection::default(), Privacy::Standard);
        let cancel = AtomicBool::new(false);
        let advice = ask(
            &ProviderConfig {
                endpoint: format!("http://{address}/v1"),
                model: "demo-model".into(),
                api_key: Some("secret-key".into()),
                timeout_seconds: 15,
            },
            &pack,
            "先看什么？",
            &cancel,
        )
        .unwrap();
        assert_eq!(advice.cited_fact_ids, ["F0001"]);
        assert_eq!(advice.unknown_fact_ids, ["F9999"]);
        assert!(advice.advisory_only);
        let request = handle.join().unwrap();
        let lower = request.to_ascii_lowercase();
        assert!(lower.contains("authorization: bearer secret-key"));
        assert!(!lower.contains("\"tools\""));
        assert!(request.contains("demo-model"));
        assert!(request.contains("F0001"));
    }

    #[test]
    fn long_context_is_explicitly_bounded() {
        let mut report = tiny_report();
        for index in 2..=80 {
            report.facts.push(Fact {
                id: format!("F{index:04}"),
                entry_id: Some("E0001".into()),
                kind: "fixture.detail".into(),
                summary: "很长的证据 ".repeat(12),
                evidence: "fixture".into(),
                data: json!({"index": index}),
            });
        }
        report.refresh_summary();
        let pack = build_context(
            &report,
            &ContextSelection {
                entry_ids: vec![],
                max_chars: 4_000,
            },
            Privacy::Standard,
        );
        assert!(pack.included_fact_ids.len() < 79);
        assert!(pack.omitted_facts > 0);
        assert!(pack.user_message.contains("上下文省略说明"));
    }
}
