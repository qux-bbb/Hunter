//! Built-in DLL name watch list distilled from public DLL side-loading
//! reports. A name match is a candidate only: legitimate applications and
//! open-source components can ship files with the same names.

use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize)]
pub struct BuiltinWatchDll {
    pub name: &'static str,
    pub class: &'static str,
    pub usage: &'static str,
    pub source: &'static str,
}

/// Curated on 2026-12-23 from public vendor and incident-response reports.
/// See `docs/dll-watchlist.md` for links and the full caveats.
pub const BUILTIN_WATCH_DLLS: &[BuiltinWatchDll] = &[
    BuiltinWatchDll {
        name: "version.dll",
        class: "系统库劫持",
        usage: "伪造版本查询库、转发导出并继续投递；360 提到为以往常见的白加黑劫持目标。",
        source: "360 安全 2025-12",
    },
    BuiltinWatchDll {
        name: "userenv.dll",
        class: "系统库劫持",
        usage: "360 与另一常见劫持目标 version.dll 并列提及。",
        source: "360 安全 2025-12",
    },
    BuiltinWatchDll {
        name: "cryptbase.dll",
        class: "系统库劫持",
        usage: "投放到微信安装目录，由 crashpad_handler 启动链加载恶意加密 API 代理。",
        source: "360 安全 2025-11",
    },
    BuiltinWatchDll {
        name: "d3dcompiler_74.dll",
        class: "系统库劫持",
        usage: "与 cryptbase.dll 同一微信劫持活动中的另一伪造系统库名称。",
        source: "360 安全 2025-11",
    },
    BuiltinWatchDll {
        name: "libcurl.dll",
        class: "组件侧载",
        usage: "OTGContainer.exe 同目录恶意 libcurl.dll，DllMain 读取同目录加密数据并转入后续加载。",
        source: "银狐应急复盘 2026-07",
    },
    BuiltinWatchDll {
        name: "libcef.dll",
        class: "组件侧载",
        usage: "合法签名的 CEFProcess.exe 导入同目录未签名 libcef.dll；另有利用 libcef.dll 反射加载的变种。",
        source: "亚信安全 2025-11；微步在线 2025-12",
    },
    BuiltinWatchDll {
        name: "UxEnhance64.dll",
        class: "组件侧载",
        usage: "银狐 MSI 安装包释放到 Public 随机目录的侧加载 DLL 组件。",
        source: "奇安信天穹沙箱 2026-08",
    },
    BuiltinWatchDll {
        name: "XPSPLOG.dll",
        class: "组件侧载",
        usage: "随机命名宿主 EXE 同目录侧加载 XPSPLOG.dll，其导出函数解密并执行载荷。",
        source: "火绒安全 2026-07",
    },
    BuiltinWatchDll {
        name: "npwzwmc64.dll",
        class: "组件侧载",
        usage: "火绒报告样本 overlay 解出的侧加载 DLL，承载后续阶段组件。",
        source: "火绒安全 2026-07",
    },
    BuiltinWatchDll {
        name: "wjcapture.dll",
        class: "组件侧载",
        usage: "篡改的模拟器安装包释放的白加黑组件，读取 Update.xml 并在内存执行解密载荷。",
        source: "瑞星 2026-07",
    },
    BuiltinWatchDll {
        name: "Pal7Base.dll",
        class: "组件侧载",
        usage: "腾讯签名的 Pal7.exe 同目录恶意 DLL；使用指令膨胀规避静态检测。",
        source: "奇安信攻防社区 2026-10",
    },
    BuiltinWatchDll {
        name: "assimp-vc142-mt.dll",
        class: "组件侧载",
        usage: "与 Pal7Base.dll 同批投递的第二组白加黑恶意 DLL，同样使用指令膨胀。",
        source: "奇安信攻防社区 2026-10",
    },
    BuiltinWatchDll {
        name: "DBGBufferp.dll",
        class: "组件侧载",
        usage: "仿冒 FinalShell 的银狐活动投放的白加黑恶意 DLL，负责持久化及后续加载。",
        source: "安天 CERT 2025-09",
    },
    BuiltinWatchDll {
        name: "stardict-editor.dll",
        class: "组件侧载",
        usage: "仿冒 WPS 安装包的白加黑组件；同名 DLL 对同目录 _8 文件解密。",
        source: "安天 CERT 2025-11",
    },
    BuiltinWatchDll {
        name: "dll1.dll",
        class: "样本命名模块",
        usage: "与 stardict-editor.dll 同批出现的加载 DLL，对解密后的载荷继续加载。",
        source: "安天 CERT 2025-11",
    },
];

/// Lowercase names always included in the watch list, before user-provided
/// `--watch-dll` names. Sorted and deduplicated.
pub fn builtin_watch_names() -> Vec<String> {
    let mut names: Vec<String> = BUILTIN_WATCH_DLLS
        .iter()
        .map(|item| item.name.to_ascii_lowercase())
        .collect();
    names.sort();
    names.dedup();
    names
}

pub fn is_builtin_watch(name: &str) -> bool {
    BUILTIN_WATCH_DLLS
        .iter()
        .any(|item| item.name.eq_ignore_ascii_case(name))
}

/// Merge the built-in list with already normalized user watch names.
pub fn merged_watch_names(normalized_user_watch: &[String]) -> Vec<String> {
    let mut names = builtin_watch_names();
    names.extend(normalized_user_watch.iter().cloned());
    names.sort();
    names.dedup();
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_names_are_unique_normalized_dll_basenames() {
        let names = builtin_watch_names();
        assert!(names.len() >= 10);
        for name in &names {
            assert!(name.ends_with(".dll"), "{name}");
            assert!(!name.contains(['/', '\\', '*', '?']), "{name}");
            assert_eq!(name, &name.to_ascii_lowercase());
        }
        assert_eq!(
            names
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            names.len()
        );
        assert!(is_builtin_watch("VeRsIoN.DLL"));
        assert!(!is_builtin_watch("example.dll"));
    }

    #[test]
    fn builtin_and_user_names_merge_without_duplicates() {
        let merged = merged_watch_names(&["custom.dll".into(), "version.dll".into()]);
        assert!(!is_builtin_watch("custom.dll"));
        assert_eq!(
            merged.iter().filter(|name| *name == "version.dll").count(),
            1
        );
        assert!(merged.iter().any(|name| name == "custom.dll"));
    }
}
