use std::collections::{HashMap, HashSet};

use crate::model::ProcessInfo;

pub fn resolve_processes(pids: &HashSet<u32>) -> HashMap<u32, ProcessInfo> {
    let mut result: HashMap<u32, ProcessInfo> = HashMap::new();
    let mut missing_names: Vec<u32> = Vec::new();

    for &pid in pids {
        if pid == 0 {
            continue;
        }
        if pid == 4 {
            result.insert(
                pid,
                ProcessInfo {
                    name: Some("System".to_string()),
                    executable_path: None,
                },
            );
            continue;
        }

        let executable_path = query_process_path(pid);
        let name = executable_path.as_deref().and_then(file_name_from_path);
        if name.is_none() {
            missing_names.push(pid);
        }
        result.insert(
            pid,
            ProcessInfo {
                name,
                executable_path,
            },
        );
    }

    if !missing_names.is_empty() {
        let fallback_names = snapshot_process_names();
        for pid in missing_names {
            if let Some(name) = fallback_names.get(&pid) {
                if let Some(info) = result.get_mut(&pid) {
                    info.name = Some(name.clone());
                }
            }
        }
    }

    result
}

pub fn resolve_process(pid: u32) -> ProcessInfo {
    let pids = HashSet::from([pid]);
    resolve_processes(&pids).remove(&pid).unwrap_or_default()
}

pub(crate) fn file_name_from_path(path: &str) -> Option<String> {
    path.rsplit(['\\', '/'])
        .next()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_string)
}

#[cfg(windows)]
fn query_process_path(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }

    let mut buffer = vec![0u16; 32_768];
    let mut length = buffer.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut length) };
    unsafe {
        CloseHandle(handle);
    }

    if ok == 0 || length == 0 {
        return None;
    }
    let length = (length as usize).min(buffer.len());
    Some(String::from_utf16_lossy(&buffer[..length]))
}

#[cfg(not(windows))]
fn query_process_path(_pid: u32) -> Option<String> {
    None
}

#[cfg(windows)]
fn snapshot_process_names() -> HashMap<u32, String> {
    use std::mem::size_of;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    let mut names = HashMap::new();
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot.is_null() || snapshot == INVALID_HANDLE_VALUE {
        return names;
    }

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

    let mut has_entry = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
    while has_entry {
        let end = entry
            .szExeFile
            .iter()
            .position(|&unit| unit == 0)
            .unwrap_or(entry.szExeFile.len());
        if end > 0 {
            let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
            if !name.is_empty() {
                names.insert(entry.th32ProcessID, name);
            }
        }
        has_entry = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }

    unsafe {
        CloseHandle(snapshot);
    }
    names
}

#[cfg(not(windows))]
fn snapshot_process_names() -> HashMap<u32, String> {
    HashMap::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_executable_name_from_windows_paths() {
        assert_eq!(
            file_name_from_path(r"C:\Program Files\PostgreSQL\18\bin\postgres.exe").as_deref(),
            Some("postgres.exe")
        );
        assert_eq!(
            file_name_from_path("C:/Tools/nginx.exe").as_deref(),
            Some("nginx.exe")
        );
        assert_eq!(
            file_name_from_path("postgres.exe").as_deref(),
            Some("postgres.exe")
        );
        assert_eq!(file_name_from_path(r"C:\").as_deref(), None);
        assert_eq!(file_name_from_path("").as_deref(), None);
    }

    #[test]
    fn resolves_current_process_and_path() {
        let pid = std::process::id();
        let info = resolve_process(pid);
        assert!(
            info.name
                .as_deref()
                .is_some_and(|name| name.to_ascii_lowercase().ends_with(".exe"))
        );
        assert!(
            info.executable_path
                .as_deref()
                .is_some_and(|path| path.to_ascii_lowercase().ends_with(".exe"))
        );
    }

    #[test]
    fn handles_special_and_unavailable_pids_gracefully() {
        assert_eq!(resolve_process(0), ProcessInfo::empty());
        assert_eq!(resolve_process(4).name.as_deref(), Some("System"));
        let missing = resolve_process(u32::MAX - 7);
        assert_eq!(missing.executable_path, None);
    }
}
