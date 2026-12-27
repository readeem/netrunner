use std::ffi::c_void;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

type FnGetFileVersionInfoA = unsafe extern "system" fn(*const u8, u32, u32, *mut c_void) -> i32;
type FnGetFileVersionInfoByHandle =
    unsafe extern "system" fn(u32, *mut c_void, *mut *mut c_void, *mut u32) -> i32;
type FnGetFileVersionInfoExA =
    unsafe extern "system" fn(u32, *const u8, u32, u32, *mut c_void) -> i32;
type FnGetFileVersionInfoExW =
    unsafe extern "system" fn(u32, *const u16, u32, u32, *mut c_void) -> i32;
type FnGetFileVersionInfoSizeA = unsafe extern "system" fn(*const u8, *mut u32) -> u32;
type FnGetFileVersionInfoSizeExA = unsafe extern "system" fn(u32, *const u8, *mut u32) -> u32;
type FnGetFileVersionInfoSizeExW = unsafe extern "system" fn(u32, *const u16, *mut u32) -> u32;
type FnGetFileVersionInfoSizeW = unsafe extern "system" fn(*const u16, *mut u32) -> u32;
type FnGetFileVersionInfoW = unsafe extern "system" fn(*const u16, u32, u32, *mut c_void) -> i32;
type FnVerFindFileA = unsafe extern "system" fn(
    u32,
    *const u8,
    *const u8,
    *const u8,
    *mut u8,
    *mut u32,
    *mut u8,
    *mut u32,
) -> u32;
type FnVerFindFileW = unsafe extern "system" fn(
    u32,
    *const u16,
    *const u16,
    *const u16,
    *mut u16,
    *mut u32,
    *mut u16,
    *mut u32,
) -> u32;
type FnVerInstallFileA = unsafe extern "system" fn(
    u32,
    *const u8,
    *const u8,
    *const u8,
    *const u8,
    *const u8,
    *mut u8,
    *mut u32,
) -> u32;
type FnVerInstallFileW = unsafe extern "system" fn(
    u32,
    *const u16,
    *const u16,
    *const u16,
    *const u16,
    *const u16,
    *mut u16,
    *mut u32,
) -> u32;
type FnVerLanguageNameA = unsafe extern "system" fn(u32, *mut u8, u32) -> u32;
type FnVerLanguageNameW = unsafe extern "system" fn(u32, *mut u16, u32) -> u32;
type FnVerQueryValueA =
    unsafe extern "system" fn(*const c_void, *const u8, *mut *mut c_void, *mut u32) -> i32;
type FnVerQueryValueW =
    unsafe extern "system" fn(*const c_void, *const u16, *mut *mut c_void, *mut u32) -> i32;

struct RealVersion {
    get_file_version_info_a: Option<FnGetFileVersionInfoA>,
    get_file_version_info_by_handle: Option<FnGetFileVersionInfoByHandle>,
    get_file_version_info_ex_a: Option<FnGetFileVersionInfoExA>,
    get_file_version_info_ex_w: Option<FnGetFileVersionInfoExW>,
    get_file_version_info_size_a: Option<FnGetFileVersionInfoSizeA>,
    get_file_version_info_size_ex_a: Option<FnGetFileVersionInfoSizeExA>,
    get_file_version_info_size_ex_w: Option<FnGetFileVersionInfoSizeExW>,
    get_file_version_info_size_w: Option<FnGetFileVersionInfoSizeW>,
    get_file_version_info_w: Option<FnGetFileVersionInfoW>,
    ver_find_file_a: Option<FnVerFindFileA>,
    ver_find_file_w: Option<FnVerFindFileW>,
    ver_install_file_a: Option<FnVerInstallFileA>,
    ver_install_file_w: Option<FnVerInstallFileW>,
    ver_language_name_a: Option<FnVerLanguageNameA>,
    ver_language_name_w: Option<FnVerLanguageNameW>,
    ver_query_value_a: Option<FnVerQueryValueA>,
    ver_query_value_w: Option<FnVerQueryValueW>,
}

static REAL: OnceLock<Option<RealVersion>> = OnceLock::new();

fn real() -> Option<&'static RealVersion> {
    REAL.get_or_init(load_system_version).as_ref()
}

fn load_system_version() -> Option<RealVersion> {
    let mut buf = [0u16; 260];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), 260) } as usize;
    if len == 0 || len >= buf.len() {
        return None;
    }

    let mut path = Vec::with_capacity(len + 16);
    path.extend_from_slice(&buf[..len]);
    for ch in "\\version.dll\0".encode_utf16() {
        path.push(ch);
    }

    let module: HMODULE = unsafe { LoadLibraryW(path.as_ptr()) };
    if module.is_null() {
        return None;
    }

    macro_rules! proc {
        ($name:literal, $ty:ty) => {{
            let raw = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) };
            raw.map(|f| unsafe { std::mem::transmute::<_, $ty>(f) })
        }};
    }

    Some(RealVersion {
        get_file_version_info_a: proc!("GetFileVersionInfoA", FnGetFileVersionInfoA),
        get_file_version_info_by_handle: proc!(
            "GetFileVersionInfoByHandle",
            FnGetFileVersionInfoByHandle
        ),
        get_file_version_info_ex_a: proc!("GetFileVersionInfoExA", FnGetFileVersionInfoExA),
        get_file_version_info_ex_w: proc!("GetFileVersionInfoExW", FnGetFileVersionInfoExW),
        get_file_version_info_size_a: proc!("GetFileVersionInfoSizeA", FnGetFileVersionInfoSizeA),
        get_file_version_info_size_ex_a: proc!(
            "GetFileVersionInfoSizeExA",
            FnGetFileVersionInfoSizeExA
        ),
        get_file_version_info_size_ex_w: proc!(
            "GetFileVersionInfoSizeExW",
            FnGetFileVersionInfoSizeExW
        ),
        get_file_version_info_size_w: proc!("GetFileVersionInfoSizeW", FnGetFileVersionInfoSizeW),
        get_file_version_info_w: proc!("GetFileVersionInfoW", FnGetFileVersionInfoW),
        ver_find_file_a: proc!("VerFindFileA", FnVerFindFileA),
        ver_find_file_w: proc!("VerFindFileW", FnVerFindFileW),
        ver_install_file_a: proc!("VerInstallFileA", FnVerInstallFileA),
        ver_install_file_w: proc!("VerInstallFileW", FnVerInstallFileW),
        ver_language_name_a: proc!("VerLanguageNameA", FnVerLanguageNameA),
        ver_language_name_w: proc!("VerLanguageNameW", FnVerLanguageNameW),
        ver_query_value_a: proc!("VerQueryValueA", FnVerQueryValueA),
        ver_query_value_w: proc!("VerQueryValueW", FnVerQueryValueW),
    })
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub unsafe extern "system" fn GetFileVersionInfoA(
    filename: *const u8,
    handle: u32,
    len: u32,
    data: *mut c_void,
) -> i32 {
    let Some(f) = real().and_then(|r| r.get_file_version_info_a) else {
        return 0;
    };
    unsafe { f(filename, handle, len, data) }
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub unsafe extern "system" fn GetFileVersionInfoByHandle(
    flags: u32,
    file: *mut c_void,
    data: *mut *mut c_void,
    len: *mut u32,
) -> i32 {
    let Some(f) = real().and_then(|r| r.get_file_version_info_by_handle) else {
        return 0;
    };
    unsafe { f(flags, file, data, len) }
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub unsafe extern "system" fn GetFileVersionInfoExA(
    flags: u32,
    filename: *const u8,
    handle: u32,
    len: u32,
    data: *mut c_void,
) -> i32 {
    let Some(f) = real().and_then(|r| r.get_file_version_info_ex_a) else {
        return 0;
    };
    unsafe { f(flags, filename, handle, len, data) }
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub unsafe extern "system" fn GetFileVersionInfoExW(
    flags: u32,
    filename: *const u16,
    handle: u32,
    len: u32,
    data: *mut c_void,
) -> i32 {
    let Some(f) = real().and_then(|r| r.get_file_version_info_ex_w) else {
        return 0;
    };
    unsafe { f(flags, filename, handle, len, data) }
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub unsafe extern "system" fn GetFileVersionInfoSizeA(
    filename: *const u8,
    handle: *mut u32,
) -> u32 {
    let Some(f) = real().and_then(|r| r.get_file_version_info_size_a) else {
        return 0;
    };
    unsafe { f(filename, handle) }
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub unsafe extern "system" fn GetFileVersionInfoSizeExA(
    flags: u32,
    filename: *const u8,
    handle: *mut u32,
) -> u32 {
    let Some(f) = real().and_then(|r| r.get_file_version_info_size_ex_a) else {
        return 0;
    };
    unsafe { f(flags, filename, handle) }
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub unsafe extern "system" fn GetFileVersionInfoSizeExW(
    flags: u32,
    filename: *const u16,
    handle: *mut u32,
) -> u32 {
    let Some(f) = real().and_then(|r| r.get_file_version_info_size_ex_w) else {
        return 0;
    };
    unsafe { f(flags, filename, handle) }
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub unsafe extern "system" fn GetFileVersionInfoSizeW(
    filename: *const u16,
    handle: *mut u32,
) -> u32 {
    let Some(f) = real().and_then(|r| r.get_file_version_info_size_w) else {
        return 0;
    };
    unsafe { f(filename, handle) }
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub unsafe extern "system" fn GetFileVersionInfoW(
    filename: *const u16,
    handle: u32,
    len: u32,
    data: *mut c_void,
) -> i32 {
    let Some(f) = real().and_then(|r| r.get_file_version_info_w) else {
        return 0;
    };
    unsafe { f(filename, handle, len, data) }
}

#[unsafe(no_mangle)]
#[allow(non_snake_case, clippy::too_many_arguments)]
pub unsafe extern "system" fn VerFindFileA(
    flags: u32,
    file_name: *const u8,
    win_dir: *const u8,
    app_dir: *const u8,
    cur_dir: *mut u8,
    cur_dir_len: *mut u32,
    dest_dir: *mut u8,
    dest_dir_len: *mut u32,
) -> u32 {
    let Some(f) = real().and_then(|r| r.ver_find_file_a) else {
        return 0;
    };
    unsafe {
        f(
            flags,
            file_name,
            win_dir,
            app_dir,
            cur_dir,
            cur_dir_len,
            dest_dir,
            dest_dir_len,
        )
    }
}

#[unsafe(no_mangle)]
#[allow(non_snake_case, clippy::too_many_arguments)]
pub unsafe extern "system" fn VerFindFileW(
    flags: u32,
    file_name: *const u16,
    win_dir: *const u16,
    app_dir: *const u16,
    cur_dir: *mut u16,
    cur_dir_len: *mut u32,
    dest_dir: *mut u16,
    dest_dir_len: *mut u32,
) -> u32 {
    let Some(f) = real().and_then(|r| r.ver_find_file_w) else {
        return 0;
    };
    unsafe {
        f(
            flags,
            file_name,
            win_dir,
            app_dir,
            cur_dir,
            cur_dir_len,
            dest_dir,
            dest_dir_len,
        )
    }
}

#[unsafe(no_mangle)]
#[allow(non_snake_case, clippy::too_many_arguments)]
pub unsafe extern "system" fn VerInstallFileA(
    flags: u32,
    src_file: *const u8,
    dst_file: *const u8,
    src_dir: *const u8,
    dst_dir: *const u8,
    cur_dir: *const u8,
    tmp_file: *mut u8,
    tmp_file_len: *mut u32,
) -> u32 {
    let Some(f) = real().and_then(|r| r.ver_install_file_a) else {
        return 0;
    };
    unsafe {
        f(
            flags,
            src_file,
            dst_file,
            src_dir,
            dst_dir,
            cur_dir,
            tmp_file,
            tmp_file_len,
        )
    }
}

#[unsafe(no_mangle)]
#[allow(non_snake_case, clippy::too_many_arguments)]
pub unsafe extern "system" fn VerInstallFileW(
    flags: u32,
    src_file: *const u16,
    dst_file: *const u16,
    src_dir: *const u16,
    dst_dir: *const u16,
    cur_dir: *const u16,
    tmp_file: *mut u16,
    tmp_file_len: *mut u32,
) -> u32 {
    let Some(f) = real().and_then(|r| r.ver_install_file_w) else {
        return 0;
    };
    unsafe {
        f(
            flags,
            src_file,
            dst_file,
            src_dir,
            dst_dir,
            cur_dir,
            tmp_file,
            tmp_file_len,
        )
    }
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub unsafe extern "system" fn VerLanguageNameA(lang: u32, out: *mut u8, len: u32) -> u32 {
    let Some(f) = real().and_then(|r| r.ver_language_name_a) else {
        return 0;
    };
    unsafe { f(lang, out, len) }
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub unsafe extern "system" fn VerLanguageNameW(lang: u32, out: *mut u16, len: u32) -> u32 {
    let Some(f) = real().and_then(|r| r.ver_language_name_w) else {
        return 0;
    };
    unsafe { f(lang, out, len) }
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub unsafe extern "system" fn VerQueryValueA(
    block: *const c_void,
    sub_block: *const u8,
    buffer: *mut *mut c_void,
    len: *mut u32,
) -> i32 {
    let Some(f) = real().and_then(|r| r.ver_query_value_a) else {
        return 0;
    };
    unsafe { f(block, sub_block, buffer, len) }
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub unsafe extern "system" fn VerQueryValueW(
    block: *const c_void,
    sub_block: *const u16,
    buffer: *mut *mut c_void,
    len: *mut u32,
) -> i32 {
    let Some(f) = real().and_then(|r| r.ver_query_value_w) else {
        return 0;
    };
    unsafe { f(block, sub_block, buffer, len) }
}
