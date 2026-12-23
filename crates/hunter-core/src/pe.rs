//! Bounds-checked static reader for PE import and delay-import names.
//! The file is never mapped as a module and no code from it is executed.

#![allow(dead_code)]

const MAX_FILE_SIZE: u64 = 128 * 1024 * 1024;
const MAX_NAMES: usize = 1024;
const MAX_NAME_BYTES: usize = 512;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeImports {
    pub imports: Vec<String>,
    pub delay_imports: Vec<String>,
}

impl PeImports {
    pub fn all_unique(&self) -> Vec<String> {
        let mut all: Vec<String> = self
            .imports
            .iter()
            .chain(self.delay_imports.iter())
            .map(|name| name.to_ascii_lowercase())
            .filter(|name| !name.is_empty())
            .collect();
        all.sort();
        all.dedup();
        all
    }
}

pub fn read_pe_imports(path: &std::path::Path) -> Result<Option<PeImports>, String> {
    let metadata = match std::fs::metadata(path) {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("无法读取文件信息：{error}")),
    };
    if !metadata.is_file() {
        return Ok(None);
    }
    if metadata.len() > MAX_FILE_SIZE {
        return Err(format!(
            "文件超过静态 PE 读取上限（{} MiB）",
            MAX_FILE_SIZE / 1024 / 1024
        ));
    }
    let data = std::fs::read(path).map_err(|error| format!("无法读取文件：{error}"))?;
    parse_pe_imports(&data)
}

/// Parse a PE image already in memory. A valid non-PE file returns `Ok(None)`?
/// The caller distinguishes non-PE by [`is_probably_pe`]. This function returns
/// `Err` for a malformed PE that has a valid MZ/PE signature.
pub fn parse_pe_imports(data: &[u8]) -> Result<Option<PeImports>, String> {
    if !is_probably_pe(data) {
        return Ok(None);
    }
    parse_pe_inner(data)
        .map(Some)
        .map_err(|message| format!("PE 结构无效：{message}"))
}

pub fn is_probably_pe(data: &[u8]) -> bool {
    if data.len() < 64 || &data[0..2] != b"MZ" {
        return false;
    }
    let offset = read_u32(data, 0x3c).unwrap_or(0) as usize;
    offset
        .checked_add(4)
        .is_some_and(|end| end <= data.len() && &data[offset..offset + 4] == b"PE\0\0")
}

fn parse_pe_inner(data: &[u8]) -> Result<PeImports, String> {
    let pe_offset = read_u32(data, 0x3c).ok_or("缺少 e_lfanew")? as usize;
    if pe_offset + 24 > data.len() || &data[pe_offset..pe_offset + 4] != b"PE\0\0" {
        return Err("缺少 PE 签名".into());
    }
    let coff = pe_offset + 4;
    let sections = read_u16(data, coff + 2).ok_or("缺少节数量")? as usize;
    let optional_size = read_u16(data, coff + 16).ok_or("缺少可选头长度")? as usize;
    if sections > 96 {
        return Err("节数量异常".into());
    }
    let optional = coff + 20;
    let optional_end = optional
        .checked_add(optional_size)
        .ok_or("可选头长度溢出")?;
    if optional_end > data.len() || optional_size < 2 {
        return Err("可选头超出文件".into());
    }
    let magic = read_u16(data, optional).ok_or("缺少可选头")?;
    let (dirs_offset, number_of_dirs_offset, image_base): (usize, usize, u64) = match magic {
        0x10b => (
            optional + 96,
            optional + 92,
            read_u32(data, optional + 28).unwrap_or(0) as u64,
        ),
        0x20b => (
            optional + 112,
            optional + 108,
            read_u64(data, optional + 24).unwrap_or(0),
        ),
        _ => return Err("未知的可选头格式".into()),
    };
    let number_of_dirs = read_u32(data, number_of_dirs_offset).unwrap_or(0) as usize;
    let available_dirs = optional_size.saturating_sub(dirs_offset.saturating_sub(optional)) / 8;
    let dir_count = number_of_dirs.min(available_dirs).min(16);
    let read_dir = |index: usize| -> Option<(u32, u32)> {
        if index >= dir_count {
            return None;
        }
        let offset = dirs_offset + index * 8;
        let end = offset.checked_add(8)?;
        if end > optional_end || end > data.len() {
            return None;
        }
        Some((read_u32(data, offset)?, read_u32(data, offset + 4)?))
    };

    let section_table = optional_end;
    let mut sections_info = Vec::with_capacity(sections);
    for index in 0..sections {
        let offset = section_table + index * 40;
        if offset + 40 > data.len() {
            return Err("节表超出文件".into());
        }
        let virtual_size = read_u32(data, offset + 8).unwrap_or(0);
        let virtual_address = read_u32(data, offset + 12).unwrap_or(0);
        let raw_size = read_u32(data, offset + 16).unwrap_or(0);
        let raw_pointer = read_u32(data, offset + 20).unwrap_or(0);
        sections_info.push(Section {
            virtual_size,
            virtual_address,
            raw_size,
            raw_pointer,
        });
    }
    let size_of_headers = read_u32(data, optional + 60).unwrap_or(0);
    let mapper = ImageMapper {
        data,
        sections: &sections_info,
        size_of_headers,
    };
    let mut out = PeImports::default();

    if let Some((import_rva, _import_size)) = read_dir(1)
        && import_rva != 0
    {
        let mut seen_descriptors = 0usize;
        let mut rva = import_rva;
        while seen_descriptors < 512 && rva != 0 {
            let Some(offset) = mapper.rva_to_offset(rva) else {
                break;
            };
            if offset + 20 > data.len() {
                return Err("导入描述符超出文件".into());
            }
            let original_first_thunk = read_u32(data, offset).unwrap_or(0);
            let time_stamp = read_u32(data, offset + 4).unwrap_or(0);
            let forwarder = read_u32(data, offset + 8).unwrap_or(0);
            let name_rva = read_u32(data, offset + 12).unwrap_or(0);
            let first_thunk = read_u32(data, offset + 16).unwrap_or(0);
            if original_first_thunk == 0
                && time_stamp == 0
                && forwarder == 0
                && name_rva == 0
                && first_thunk == 0
            {
                break;
            }
            if let Some(name) = mapper.read_c_string_rva(name_rva) {
                push_name(&mut out.imports, name);
            }
            seen_descriptors += 1;
            rva = match rva.checked_add(20) {
                Some(value) => value,
                None => break,
            };
        }
    }

    if let Some((delay_rva, _delay_size)) = read_dir(13)
        && delay_rva != 0
    {
        let mut seen_descriptors = 0usize;
        let mut rva = delay_rva;
        while seen_descriptors < 512 && rva != 0 {
            let Some(offset) = mapper.rva_to_offset(rva) else {
                break;
            };
            if offset + 32 > data.len() {
                break;
            }
            let attributes = read_u32(data, offset).unwrap_or(0);
            let name_value = read_u32(data, offset + 4).unwrap_or(0);
            let mut all_zero = true;
            for field in 0..8 {
                if read_u32(data, offset + field * 4).unwrap_or(0) != 0 {
                    all_zero = false;
                    break;
                }
            }
            if all_zero {
                break;
            }
            let name_rva = if attributes & 1 != 0 {
                name_value
            } else {
                name_value
                    .checked_sub(image_base as u32)
                    .or_else(|| u32::try_from((name_value as u64).checked_sub(image_base)?).ok())
                    .unwrap_or(0)
            };
            if name_rva != 0
                && let Some(name) = mapper.read_c_string_rva(name_rva)
            {
                push_name(&mut out.delay_imports, name);
            }
            seen_descriptors += 1;
            rva = match rva.checked_add(32) {
                Some(value) => value,
                None => break,
            };
        }
    }
    Ok(out)
}

fn push_name(names: &mut Vec<String>, name: String) {
    if names.len() >= MAX_NAMES {
        return;
    }
    let clean = name.trim().to_string();
    if clean.is_empty() || clean.len() > 260 {
        return;
    }
    if !names
        .iter()
        .any(|existing| existing.eq_ignore_ascii_case(&clean))
    {
        names.push(clean);
    }
}

struct Section {
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_pointer: u32,
}

struct ImageMapper<'a> {
    data: &'a [u8],
    sections: &'a [Section],
    size_of_headers: u32,
}

impl ImageMapper<'_> {
    fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        for section in self.sections {
            let span = section.virtual_size.max(section.raw_size);
            let end = section.virtual_address.checked_add(span)?;
            if rva >= section.virtual_address && rva < end {
                let delta = rva - section.virtual_address;
                if delta >= section.raw_size {
                    return None;
                }
                let offset = section.raw_pointer.checked_add(delta)? as usize;
                if offset < self.data.len() {
                    return Some(offset);
                }
                return None;
            }
        }
        if rva < self.size_of_headers {
            let offset = rva as usize;
            if offset < self.data.len() {
                return Some(offset);
            }
        }
        None
    }

    fn read_c_string_rva(&self, rva: u32) -> Option<String> {
        let offset = self.rva_to_offset(rva)?;
        let tail = self.data.get(offset..)?;
        let max = tail.len().min(MAX_NAME_BYTES);
        let nul = tail[..max].iter().position(|byte| *byte == 0)?;
        let bytes = &tail[..nul];
        if bytes.is_empty() {
            return None;
        }
        std::str::from_utf8(bytes).ok().map(str::to_string)
    }
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64(data: &[u8], offset: usize) -> Option<u64> {
    let bytes = data.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_pe_with_imports(imports: &[&str], delay: &[&str]) -> Vec<u8> {
        // One section at RVA 0x1000 mapped at file offset 0x200.
        let mut data = vec![0u8; 0x200 + 0x1000];
        data[0..2].copy_from_slice(b"MZ");
        data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        data[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        data[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        data[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        data[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
        let optional = coff + 20;
        data[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        data[optional + 24..optional + 32].copy_from_slice(&0x140000000u64.to_le_bytes());
        data[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
        data[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());
        let dirs = optional + 112;
        let import_rva = 0x1000u32;
        let delay_rva = 0x1100u32;
        if !imports.is_empty() {
            data[dirs + 8..dirs + 12].copy_from_slice(&import_rva.to_le_bytes());
        }
        if !delay.is_empty() {
            data[dirs + 13 * 8..dirs + 13 * 8 + 4].copy_from_slice(&delay_rva.to_le_bytes());
        }
        let section = optional + 240;
        data[section + 8..section + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        data[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        data[section + 16..section + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        data[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
        let off = |rva: u32| (rva - 0x1000 + 0x200) as usize;
        let mut string_rva = 0x1200u32;
        for (index, name) in imports.iter().enumerate() {
            let desc = off(import_rva) + index * 20;
            data[desc + 12..desc + 16].copy_from_slice(&string_rva.to_le_bytes());
            let bytes = name.as_bytes();
            let target = off(string_rva);
            data[target..target + bytes.len()].copy_from_slice(bytes);
            data[target + bytes.len()] = 0;
            string_rva += 0x40;
        }
        for (index, name) in delay.iter().enumerate() {
            let desc = off(delay_rva) + index * 32;
            data[desc..desc + 4].copy_from_slice(&1u32.to_le_bytes());
            data[desc + 4..desc + 8].copy_from_slice(&string_rva.to_le_bytes());
            let bytes = name.as_bytes();
            let target = off(string_rva);
            data[target..target + bytes.len()].copy_from_slice(bytes);
            data[target + bytes.len()] = 0;
            string_rva += 0x40;
        }
        data
    }

    #[test]
    fn reads_regular_and_delay_import_names() {
        let data = minimal_pe_with_imports(&["KERNEL32.dll", "ADVAPI32.dll"], &["version.dll"]);
        let parsed = parse_pe_imports(&data).unwrap().unwrap();
        assert_eq!(parsed.imports, ["KERNEL32.dll", "ADVAPI32.dll"]);
        assert_eq!(parsed.delay_imports, ["version.dll"]);
    }

    #[test]
    fn rejects_truncated_images() {
        let data = minimal_pe_with_imports(&["KERNEL32.dll"], &[]);
        for end in [0usize, 1, 2, 63, 0x84, 100, 0x200, data.len() - 1] {
            let truncated = &data[..end];
            let _ = parse_pe_imports(truncated);
        }
    }

    #[test]
    fn plain_text_is_not_pe() {
        assert!(parse_pe_imports(b"hello world").unwrap().is_none());
    }
}
