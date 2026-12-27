use std::ffi::{CString, c_void};
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

use netrunner_core::pe::find_import_iat_slots;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows_sys::Win32::System::Memory::{PAGE_READWRITE, VirtualProtect};

/// Patches a single IAT entry inside `host_base` for `dll_name!fn_name`, supporting both named
/// imports and ordinal imports (by matching the resolved `GetProcAddress` target).
///
/// Publishes the original function pointer into `orig_slot` with `Ordering::Release` before
/// overwriting the IAT slot so concurrent callers never observe a null original pointer.
pub unsafe fn install_iat_hook(
    host_base: *mut u8,
    image: &[u8],
    dll_name: &str,
    fn_name: &str,
    detour: *const c_void,
    orig_slot: &AtomicPtr<c_void>,
) -> bool {
    let Some(slots) = find_import_iat_slots(image, dll_name) else {
        return false;
    };

    // 1. Prefer exact import-by-name match.
    let mut matched_rva = slots
        .iter()
        .find_map(|(name, rva)| (name.as_deref() == Some(fn_name)).then_some(*rva));

    // 2. Fallback for ordinal imports (such as WS2_32 bind/sendto/recvfrom): match resolved address.
    if matched_rva.is_none() {
        let (Ok(dll_c), Ok(fn_c)) = (CString::new(dll_name), CString::new(fn_name)) else {
            return false;
        };
        let module = unsafe { GetModuleHandleA(dll_c.as_ptr().cast::<u8>()) };
        if !module.is_null()
            && let Some(resolved) = unsafe { GetProcAddress(module, fn_c.as_ptr().cast::<u8>()) }
        {
            let target_addr = resolved as usize;
            matched_rva = slots.iter().find_map(|(_, rva)| {
                #[allow(clippy::cast_ptr_alignment)]
                let slot_ptr = unsafe { host_base.add(*rva as usize).cast::<usize>() };
                let current = unsafe { slot_ptr.read_unaligned() };
                (current == target_addr).then_some(*rva)
            });
        }
    }

    let Some(slot_rva) = matched_rva else {
        return false;
    };
    #[allow(clippy::cast_ptr_alignment)]
    let slot_ptr = unsafe { host_base.add(slot_rva as usize).cast::<*const c_void>() };
    let mut old_prot = 0u32;
    if unsafe {
        VirtualProtect(
            slot_ptr.cast::<c_void>(),
            std::mem::size_of::<*const c_void>(),
            PAGE_READWRITE,
            &raw mut old_prot,
        )
    } == 0
    {
        return false;
    }

    let original = unsafe { slot_ptr.read_unaligned() };
    // Publish original target before activating the IAT detour.
    orig_slot.store(original.cast_mut(), Ordering::Release);

    unsafe {
        if (slot_ptr as usize).is_multiple_of(std::mem::align_of::<AtomicUsize>()) {
            let atomic_slot = AtomicUsize::from_ptr(slot_ptr.cast::<usize>());
            atomic_slot.store(detour as usize, Ordering::Release);
        } else {
            slot_ptr.write_unaligned(detour);
        }
        let mut unused_prot = 0u32;
        VirtualProtect(
            slot_ptr.cast::<c_void>(),
            std::mem::size_of::<*const c_void>(),
            old_prot,
            &raw mut unused_prot,
        );
    }
    true
}
