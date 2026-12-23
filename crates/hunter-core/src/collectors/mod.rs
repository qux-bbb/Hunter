pub mod command;
pub mod linux;

#[cfg(windows)]
pub mod windows;

use crate::model::{Collection, ScanOptions};

pub fn collect_current(options: &ScanOptions) -> Collection {
    let _ = options;
    #[cfg(windows)]
    {
        return windows::collect_windows();
    }
    #[cfg(target_os = "linux")]
    {
        return linux::collect_linux(&linux::LinuxRoots::actual());
    }
    #[allow(unreachable_code)]
    {
        let _ = linux::LinuxRoots::actual();
        Collection::default()
    }
}
