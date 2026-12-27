#![allow(dead_code)]

use std::ffi::c_void;

use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualProtect,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

const JMP_ABS_LEN: usize = 14;

/// Minimal x86-64 inline detour using a 14-byte `jmp [rip+0]` absolute indirect jump.
/// Caller guarantees `stolen_len >= 14` ends on an instruction boundary and contains no
/// RIP-relative instructions within the stolen prefix.
pub struct InlineHook {
    target: *mut u8,
    original: Vec<u8>,
    trampoline: *mut u8,
}

impl InlineHook {
    /// Installs the inline detour and returns the hook guard plus trampoline address.
    ///
    /// # Safety
    /// `target` must point to at least `stolen_len` valid executable bytes on an instruction
    /// boundary with no RIP-relative operands inside the stolen prefix, and `detour` must match
    /// the target's Win64 ABI signature.
    pub unsafe fn install(target: *mut u8, detour: *const u8, stolen_len: usize) -> Option<Self> {
        if target.is_null() || detour.is_null() || stolen_len < JMP_ABS_LEN {
            return None;
        }

        let trampoline_size = stolen_len + JMP_ABS_LEN;
        let trampoline = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                trampoline_size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
            .cast::<u8>()
        };
        if trampoline.is_null() {
            return None;
        }

        let mut original = vec![0u8; stolen_len];
        unsafe {
            std::ptr::copy_nonoverlapping(target, original.as_mut_ptr(), stolen_len);
            std::ptr::copy_nonoverlapping(original.as_ptr(), trampoline, stolen_len);
            write_abs_jump(trampoline.add(stolen_len), target.add(stolen_len));

            let mut old_tramp_prot = 0u32;
            if VirtualProtect(
                trampoline.cast::<c_void>(),
                trampoline_size,
                PAGE_EXECUTE_READ,
                &raw mut old_tramp_prot,
            ) == 0
            {
                VirtualFree(trampoline.cast::<c_void>(), 0, MEM_RELEASE);
                return None;
            }

            let mut old_target_prot = 0u32;
            if VirtualProtect(
                target.cast::<c_void>(),
                stolen_len,
                PAGE_EXECUTE_READWRITE,
                &raw mut old_target_prot,
            ) == 0
            {
                VirtualFree(trampoline.cast::<c_void>(), 0, MEM_RELEASE);
                return None;
            }

            write_abs_jump(target, detour);
            for i in JMP_ABS_LEN..stolen_len {
                target.add(i).write(0x90);
            }

            let mut unused_prot = 0u32;
            VirtualProtect(
                target.cast::<c_void>(),
                stolen_len,
                old_target_prot,
                &raw mut unused_prot,
            );
            FlushInstructionCache(GetCurrentProcess(), target.cast::<c_void>(), stolen_len);
            FlushInstructionCache(
                GetCurrentProcess(),
                trampoline.cast::<c_void>(),
                trampoline_size,
            );
        }

        Some(Self {
            target,
            original,
            trampoline,
        })
    }

    #[must_use]
    pub fn trampoline(&self) -> *const u8 {
        self.trampoline.cast_const()
    }
}

impl Drop for InlineHook {
    fn drop(&mut self) {
        unsafe {
            let mut old_prot = 0u32;
            if VirtualProtect(
                self.target.cast::<c_void>(),
                self.original.len(),
                PAGE_EXECUTE_READWRITE,
                &raw mut old_prot,
            ) != 0
            {
                std::ptr::copy_nonoverlapping(
                    self.original.as_ptr(),
                    self.target,
                    self.original.len(),
                );
                let mut unused_prot = 0u32;
                VirtualProtect(
                    self.target.cast::<c_void>(),
                    self.original.len(),
                    old_prot,
                    &raw mut unused_prot,
                );
                FlushInstructionCache(
                    GetCurrentProcess(),
                    self.target.cast::<c_void>(),
                    self.original.len(),
                );
            }
            VirtualFree(self.trampoline.cast::<c_void>(), 0, MEM_RELEASE);
        }
    }
}

unsafe fn write_abs_jump(dst: *mut u8, target: *const u8) {
    let mut patch = [0u8; JMP_ABS_LEN];
    // FF 25 00 00 00 00 <u64> : jmp qword ptr [rip + 0]
    patch[0] = 0xFF;
    patch[1] = 0x25;
    patch[6..14].copy_from_slice(&(target as usize as u64).to_le_bytes());
    unsafe {
        std::ptr::copy_nonoverlapping(patch.as_ptr(), dst, JMP_ABS_LEN);
    }
}
