use std::ffi::c_void;
use std::sync::atomic::{AtomicPtr, Ordering};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::Debug::{
    CONTEXT, FlushInstructionCache, GetThreadContext, SetThreadContext,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualProtect,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId, OpenThread, ResumeThread,
    SuspendThread, THREAD_GET_CONTEXT, THREAD_SET_CONTEXT, THREAD_SUSPEND_RESUME,
};

const JMP_ABS_LEN: usize = 14;
const RETURN_FALSE_PATCH: [u8; 3] = [0x31, 0xC0, 0xC3]; // xor eax, eax; ret
// CONTEXT_AMD64 (0x0010_0000) | CONTEXT_CONTROL (0x0000_0001)
const CONTEXT_CONTROL_AMD64: u32 = 0x0010_0001;

#[repr(C, align(16))]
struct AlignedContext(CONTEXT);

/// Minimal x86-64 inline detour using a 14-byte `jmp [rip+0]` absolute indirect jump.
/// Caller guarantees `stolen_len >= 14` ends on an instruction boundary and contains no
/// RIP-relative instructions within the stolen prefix.
pub struct InlineHook {
    target: *mut u8,
    original: Vec<u8>,
    trampoline: *mut u8,
}

impl InlineHook {
    /// Installs the inline detour atomically with respect to other threads:
    /// suspends sibling threads, publishes the trampoline pointer into `orig_slot` before
    /// overwriting `target`, relocates any suspended thread whose RIP lies inside the stolen
    /// prologue, patches `target`, flushes the instruction cache, and resumes all threads.
    ///
    /// # Safety
    /// `target` must point to at least `stolen_len` valid executable bytes on an instruction
    /// boundary with no RIP-relative operands inside the stolen prefix, and `detour` must match
    /// the target's Win64 ABI signature.
    pub unsafe fn install(
        target: *mut u8,
        detour: *const u8,
        stolen_len: usize,
        orig_slot: &AtomicPtr<c_void>,
    ) -> Option<Self> {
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
            FlushInstructionCache(
                GetCurrentProcess(),
                trampoline.cast::<c_void>(),
                trampoline_size,
            );

            // Publish the trampoline pointer before any thread can jump to `detour`.
            orig_slot.store(trampoline.cast::<c_void>(), Ordering::Release);

            let suspended = SuspendedThreads::suspend_siblings();

            let mut old_target_prot = 0u32;
            if VirtualProtect(
                target.cast::<c_void>(),
                stolen_len,
                PAGE_EXECUTE_READWRITE,
                &raw mut old_target_prot,
            ) == 0
            {
                drop(suspended);
                orig_slot.store(std::ptr::null_mut(), Ordering::Release);
                VirtualFree(trampoline.cast::<c_void>(), 0, MEM_RELEASE);
                return None;
            }

            suspended.relocate_rip(
                target as usize as u64,
                trampoline as usize as u64,
                stolen_len,
            );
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
            drop(suspended);
        }

        Some(Self {
            target,
            original,
            trampoline,
        })
    }
}

impl Drop for InlineHook {
    fn drop(&mut self) {
        unsafe {
            let suspended = SuspendedThreads::suspend_siblings();
            let mut old_prot = 0u32;
            if VirtualProtect(
                self.target.cast::<c_void>(),
                self.original.len(),
                PAGE_EXECUTE_READWRITE,
                &raw mut old_prot,
            ) != 0
            {
                suspended.relocate_rip(
                    self.trampoline as usize as u64,
                    self.target as usize as u64,
                    self.original.len(),
                );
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
            drop(suspended);
            VirtualFree(self.trampoline.cast::<c_void>(), 0, MEM_RELEASE);
        }
    }
}

/// Minimal 3-byte x86-64 patch (`xor eax, eax; ret`) for short boolean getter functions
/// that cannot fit a 14-byte inline detour.
pub struct ReturnFalsePatch {
    target: *mut u8,
    original: [u8; 3],
}

impl ReturnFalsePatch {
    /// Suspends sibling threads, ensures no thread is executing inside the overwritten
    /// interior bytes, patches `target` to `xor eax, eax; ret`, and flushes the icache.
    ///
    /// # Safety
    /// `target` must point to the start of a valid executable x86-64 function of at least
    /// 3 bytes whose caller expects a boolean/zeroable return in `eax`/`al`.
    pub unsafe fn install(target: *mut u8) -> Option<Self> {
        if target.is_null() {
            return None;
        }
        unsafe {
            let suspended = SuspendedThreads::suspend_siblings();
            let mut original = [0u8; 3];
            std::ptr::copy_nonoverlapping(target, original.as_mut_ptr(), 3);

            // Abort cleanly if any sibling thread is paused mid-range on an interior byte
            // that would not remain identical (`0xC3` at +2 stays `ret`).
            let start = target as usize as u64;
            let unsafe_end = if original[2] == 0xC3 {
                start.saturating_add(2)
            } else {
                start.saturating_add(3)
            };
            if suspended.any_rip_in_range(start.saturating_add(1), unsafe_end) {
                return None;
            }

            let mut old_prot = 0u32;
            if VirtualProtect(
                target.cast::<c_void>(),
                RETURN_FALSE_PATCH.len(),
                PAGE_EXECUTE_READWRITE,
                &raw mut old_prot,
            ) == 0
            {
                return None;
            }
            std::ptr::copy_nonoverlapping(
                RETURN_FALSE_PATCH.as_ptr(),
                target,
                RETURN_FALSE_PATCH.len(),
            );
            let mut unused_prot = 0u32;
            VirtualProtect(
                target.cast::<c_void>(),
                RETURN_FALSE_PATCH.len(),
                old_prot,
                &raw mut unused_prot,
            );
            FlushInstructionCache(
                GetCurrentProcess(),
                target.cast::<c_void>(),
                RETURN_FALSE_PATCH.len(),
            );
            drop(suspended);

            Some(Self { target, original })
        }
    }
}

impl Drop for ReturnFalsePatch {
    fn drop(&mut self) {
        unsafe {
            let suspended = SuspendedThreads::suspend_siblings();
            let start = self.target as usize as u64;
            let unsafe_end = if self.original[2] == 0xC3 {
                start.saturating_add(2)
            } else {
                start.saturating_add(3)
            };
            if suspended.any_rip_in_range(start.saturating_add(1), unsafe_end) {
                return;
            }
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
            drop(suspended);
        }
    }
}

struct SuspendedThreads {
    handles: Vec<HANDLE>,
}

impl SuspendedThreads {
    unsafe fn suspend_siblings() -> Self {
        let mut handles = Vec::new();
        let pid = unsafe { GetCurrentProcessId() };
        let self_tid = unsafe { GetCurrentThreadId() };
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snapshot.is_null() || snapshot == INVALID_HANDLE_VALUE {
            return Self { handles };
        }

        let mut entry: THREADENTRY32 = unsafe { std::mem::zeroed() };
        entry.dwSize = u32::try_from(std::mem::size_of::<THREADENTRY32>()).unwrap_or(0);
        if unsafe { Thread32First(snapshot, &raw mut entry) } != 0 {
            loop {
                if entry.th32OwnerProcessID == pid && entry.th32ThreadID != self_tid {
                    let handle = unsafe {
                        OpenThread(
                            THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT,
                            0,
                            entry.th32ThreadID,
                        )
                    };
                    if !handle.is_null() {
                        if unsafe { SuspendThread(handle) } == u32::MAX {
                            unsafe {
                                CloseHandle(handle);
                            }
                        } else {
                            handles.push(handle);
                        }
                    }
                }
                if unsafe { Thread32Next(snapshot, &raw mut entry) } == 0 {
                    break;
                }
            }
        }
        unsafe {
            CloseHandle(snapshot);
        }
        Self { handles }
    }

    unsafe fn any_rip_in_range(&self, start: u64, end: u64) -> bool {
        if start >= end {
            return false;
        }
        for &handle in &self.handles {
            let mut ctx: AlignedContext = unsafe { std::mem::zeroed() };
            ctx.0.ContextFlags = CONTEXT_CONTROL_AMD64;
            if unsafe { GetThreadContext(handle, &raw mut ctx.0) } != 0
                && ctx.0.Rip >= start
                && ctx.0.Rip < end
            {
                return true;
            }
        }
        false
    }

    unsafe fn relocate_rip(&self, from_start: u64, to_start: u64, len: usize) {
        let from_end = from_start.saturating_add(len as u64);
        for &handle in &self.handles {
            let mut ctx: AlignedContext = unsafe { std::mem::zeroed() };
            ctx.0.ContextFlags = CONTEXT_CONTROL_AMD64;
            if unsafe { GetThreadContext(handle, &raw mut ctx.0) } != 0
                && ctx.0.Rip >= from_start
                && ctx.0.Rip < from_end
            {
                ctx.0.Rip = to_start.wrapping_add(ctx.0.Rip - from_start);
                unsafe {
                    SetThreadContext(handle, &raw const ctx.0);
                }
            }
        }
    }
}

impl Drop for SuspendedThreads {
    fn drop(&mut self) {
        for &handle in &self.handles {
            unsafe {
                ResumeThread(handle);
                CloseHandle(handle);
            }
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
