//! Runtime UAC elevation for desktop scans. The application stays asInvoker;
//! only an explicit scan action asks Windows to launch an elevated instance.

pub const ELEVATED_SCAN_ARG: &str = "--scan-after-elevation";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanRequest {
    /// Already elevated (or not Windows): scan in the current process.
    RunHere,
    /// A new elevated instance was launched and will scan after opening.
    Relaunched,
    /// The user dismissed the UAC prompt; keep the current window unchanged.
    Cancelled,
    /// Elevation could not be requested; keep the current window and explain.
    Failed(String),
}

pub fn prepare_scan() -> ScanRequest {
    #[cfg(windows)]
    {
        prepare_windows_scan()
    }
    #[cfg(not(windows))]
    {
        ScanRequest::RunHere
    }
}

#[cfg(windows)]
fn prepare_windows_scan() -> ScanRequest {
    if is_process_elevated() {
        return ScanRequest::RunHere;
    }
    match request_elevated_instance() {
        Ok(()) => ScanRequest::Relaunched,
        Err(ElevationFailure::Cancelled) => ScanRequest::Cancelled,
        Err(ElevationFailure::Failed(message)) => ScanRequest::Failed(message),
    }
}

#[cfg(windows)]
#[derive(Debug, Clone, PartialEq, Eq)]
enum ElevationFailure {
    Cancelled,
    Failed(String),
}

#[cfg(windows)]
fn request_elevated_instance() -> Result<(), ElevationFailure> {
    use std::os::windows::ffi::OsStrExt;

    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows::core::PCWSTR;

    let executable = std::env::current_exe()
        .map_err(|error| ElevationFailure::Failed(format!("无法确定当前程序路径：{error}")))?;
    let executable: Vec<u16> = executable
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let operation = "runas\0".encode_utf16().collect::<Vec<u16>>();
    let arguments = ELEVATED_SCAN_ARG
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<u16>>();
    let result = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(operation.as_ptr()),
            PCWSTR(executable.as_ptr()),
            PCWSTR(arguments.as_ptr()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    let code = result.0 as isize;
    let last_error = unsafe { windows::Win32::Foundation::GetLastError().0 };
    classify_shell_result(code, last_error)
}

#[cfg(windows)]
fn is_process_elevated() -> bool {
    use std::ffi::c_void;
    use std::mem::size_of;

    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned = 0u32;
        let result = GetTokenInformation(
            token,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION).cast::<c_void>()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        );
        let _ = CloseHandle(token);
        result.is_ok()
            && returned >= size_of::<TOKEN_ELEVATION>() as u32
            && elevation.TokenIsElevated != 0
    }
}

#[cfg(windows)]
fn classify_shell_result(code: isize, last_error: u32) -> Result<(), ElevationFailure> {
    use windows::Win32::Foundation::ERROR_CANCELLED;

    let cancelled_code = ERROR_CANCELLED.0 as isize;
    if code > 32 && code != cancelled_code {
        Ok(())
    } else if code == cancelled_code || last_error == ERROR_CANCELLED.0 {
        Err(ElevationFailure::Cancelled)
    } else {
        Err(ElevationFailure::Failed(format!(
            "ShellExecuteW 请求管理员权限失败（错误码 {code}，系统错误 {last_error}）"
        )))
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use windows::Win32::Foundation::ERROR_CANCELLED;

    #[test]
    fn shell_execute_result_classifies_success_cancel_and_failure() {
        assert_eq!(classify_shell_result(33, 0), Ok(()));
        assert_eq!(
            classify_shell_result(5, ERROR_CANCELLED.0),
            Err(ElevationFailure::Cancelled)
        );
        assert_eq!(
            classify_shell_result(ERROR_CANCELLED.0 as isize, 0),
            Err(ElevationFailure::Cancelled)
        );
        assert_eq!(
            classify_shell_result(0, ERROR_CANCELLED.0),
            Err(ElevationFailure::Cancelled)
        );
        assert!(matches!(
            classify_shell_result(5, 0),
            Err(ElevationFailure::Failed(_))
        ));
    }
}
