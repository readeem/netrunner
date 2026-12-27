#[cfg(windows)]
mod hook;
#[cfg(windows)]
mod iat;
#[cfg(windows)]
mod net_hooks;
#[cfg(windows)]
mod proxy;
#[cfg(windows)]
mod runtime;

#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(windows)]
use windows_sys::Win32::Foundation::{HMODULE, TRUE};
#[cfg(windows)]
use windows_sys::Win32::System::LibraryLoader::DisableThreadLibraryCalls;
#[cfg(windows)]
use windows_sys::Win32::System::SystemServices::{DLL_PROCESS_ATTACH, DLL_PROCESS_DETACH};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::CreateThread;
#[cfg(windows)]
use windows_sys::core::BOOL;

#[cfg(windows)]
static STARTED: AtomicBool = AtomicBool::new(false);

/// Entry point for the `version.dll` proxy.
/// Keeps work under the Windows loader lock strictly minimal: disables thread notifications and
/// spawns one detached worker thread for post-SteamStub initialization.
///
/// # Safety
/// Invoked by the Windows PE loader with a valid module handle and attachment reason.
#[cfg(windows)]
#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub unsafe extern "system" fn DllMain(
    hinst_dll: HMODULE,
    fdw_reason: u32,
    _lpv_reserved: *mut c_void,
) -> BOOL {
    if fdw_reason == DLL_PROCESS_ATTACH && !STARTED.swap(true, Ordering::SeqCst) {
        unsafe {
            DisableThreadLibraryCalls(hinst_dll);
            let handle = CreateThread(
                std::ptr::null(),
                0,
                Some(worker_entry),
                hinst_dll,
                0,
                std::ptr::null_mut(),
            );
            if !handle.is_null() {
                windows_sys::Win32::Foundation::CloseHandle(handle);
            }
        }
    } else if fdw_reason == DLL_PROCESS_DETACH {
        runtime::flush_log_nonblocking();
    }
    TRUE
}

#[cfg(windows)]
unsafe extern "system" fn worker_entry(param: *mut c_void) -> u32 {
    let module: HMODULE = param;
    let _ = std::panic::catch_unwind(|| {
        runtime::run(module);
    });
    0
}
