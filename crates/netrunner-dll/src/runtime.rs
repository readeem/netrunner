use std::cell::Cell;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use netrunner_core::config::{Config, CvarValue, MAX_CONFIG_BYTES};
use netrunner_core::logging::BoundedLogger;
use netrunner_core::pe::{PeLayout, parse_rtti_type_name};
use netrunner_core::redstone::{CvarKind, UNPACK_PROBES, all_probe_anchors, should_mirror_log};
use netrunner_core::scanner::{
    AnchorProbe, decode_cvar_init_site, decode_log_v_from_wrapper, find_binary_logger_gate,
    find_next_call_target, probe_anchors, shannon_entropy, validate_log_b_prologue,
};
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleFileNameW, GetModuleHandleW, GetProcAddress, LoadLibraryA,
};
use windows_sys::Win32::System::Threading::{CreateEventW, GetCurrentProcessId, SetEvent, Sleep};

use crate::hook::{InlineHook, ReturnFalsePatch};

const UNPACK_POLL_MS: u32 = 10;

type FnLogV = unsafe extern "system" fn(
    *mut c_void,
    u32,
    *const c_char,
    *const c_char,
    *const c_char,
    *const *const c_void,
);
type FnLogB = unsafe extern "system" fn(
    *mut c_void,
    u32,
    *const c_char,
    *const c_char,
    *const c_char,
    *mut c_void,
);
type FnVsnprintf = unsafe extern "C" fn(*mut c_char, usize, *const c_char, *const c_void) -> c_int;

struct InstalledHook(#[allow(dead_code)] InlineHook);
// Installed once on the initialization thread and kept alive for the lifetime of the process.
unsafe impl Send for InstalledHook {}
unsafe impl Sync for InstalledHook {}

struct InstalledPatch(#[allow(dead_code)] ReturnFalsePatch);
// Installed once on the initialization thread and kept alive for the lifetime of the process.
unsafe impl Send for InstalledPatch {}
unsafe impl Sync for InstalledPatch {}

struct ManagedCvar {
    name: String,
    obj_ptr: usize,
    kind: CvarKind,
    value: CvarValue,
}

struct PendingCvar {
    name: String,
    obj_off: usize,
    value: CvarValue,
}

static GLOBAL_LOG: OnceLock<Mutex<Logger>> = OnceLock::new();
static HOST_IMAGE_BOUNDS: OnceLock<(usize, usize)> = OnceLock::new();
static APPLIED_CVARS: OnceLock<Mutex<Vec<ManagedCvar>>> = OnceLock::new();
static PENDING_CVARS: OnceLock<Mutex<Vec<PendingCvar>>> = OnceLock::new();
static LOG_HOOK: OnceLock<InstalledHook> = OnceLock::new();
static LOG_B_HOOK: OnceLock<InstalledHook> = OnceLock::new();
static BINLOG_GATE_PATCH: OnceLock<InstalledPatch> = OnceLock::new();
static ORIG_LOG_V: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static ORIG_LOG_B: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static VSNPRINTF_FN: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static MIRROR_ALL_CATEGORIES: AtomicBool = AtomicBool::new(false);
static BINARY_LOGGER_DISABLED: AtomicBool = AtomicBool::new(false);

thread_local! {
    static IN_LOG_DETOUR: Cell<bool> = const { Cell::new(false) };
}

pub fn run(self_module: HMODULE) {
    let _ready = ReadySignalGuard;
    let dll_dir = module_directory(self_module).unwrap_or_else(|| PathBuf::from("."));
    let (config, config_note) = load_config(&dll_dir);

    let log_path = dll_dir.join(&config.log_file);
    let _ = GLOBAL_LOG.set(Mutex::new(Logger::open(&log_path, config.max_log_bytes)));
    MIRROR_ALL_CATEGORIES.store(config.mirror_all_categories, Ordering::Relaxed);

    log_line(&format!(
        "netrunner v{} attached (dir={})",
        env!("CARGO_PKG_VERSION"),
        dll_dir.display()
    ));
    log_line(&config_note);

    if !config.enabled {
        log_line("netrunner: disabled by configuration; leaving game untouched");
        log_line("netrunner: initialization complete");
        flush_log();
        return;
    }

    log_line(&format!(
        "config: probe_redstone_surfaces={} apply_cvar_overrides={} mirror_game_logs={} mirror_all_categories={} prefer_virtual_lan={} max_log_bytes={} unpack_timeout_ms={} cvars={}",
        config.probe_redstone_surfaces,
        config.apply_cvar_overrides,
        config.mirror_game_logs,
        config.mirror_all_categories,
        config.prefer_virtual_lan,
        config.max_log_bytes,
        config.unpack_timeout_ms,
        config.cvars.len()
    ));
    for (name, value) in &config.cvars {
        log_line(&format!("cvar.configured: {name} = {value}"));
    }

    if config.probe_redstone_surfaces
        || config.apply_cvar_overrides
        || config.mirror_game_logs
        || config.prefer_virtual_lan
        || config.log_udp_telemetry
    {
        inspect_and_instrument_host(&config);
    }

    log_line("netrunner: initialization complete");
    flush_log();
}

fn inspect_and_instrument_host(config: &Config) {
    let host_base = unsafe { GetModuleHandleW(std::ptr::null()) };
    if host_base.is_null() {
        log_line("warn: GetModuleHandleW(NULL) returned null; skipping host inspection");
        return;
    }

    let header_bytes = unsafe { std::slice::from_raw_parts(host_base.cast::<u8>(), 4096) };
    let layout = match PeLayout::parse(header_bytes) {
        Ok(layout) => layout,
        Err(err) => {
            log_line(&format!("warn: failed to parse host PE headers: {err}"));
            return;
        }
    };

    log_line(&format!(
        "host: base=0x{:016x} image_size=0x{:x} entry_rva=0x{:x} sections={}",
        host_base as usize,
        layout.image_size,
        layout.entry_point_rva,
        layout.sections.len()
    ));

    let (Some(text_sec), Some(rdata_sec)) = (layout.section(".text"), layout.section(".rdata"))
    else {
        log_line("warn: host module missing .text or .rdata section; skipping probe");
        return;
    };

    let image_len = usize::try_from(layout.image_size).unwrap_or(0);
    let _ = HOST_IMAGE_BOUNDS.set((host_base as usize, image_len));
    let image = unsafe { std::slice::from_raw_parts(host_base.cast::<u8>(), image_len) };
    let (Some(text), Some(rdata)) = (text_sec.mapped_bytes(image), rdata_sec.mapped_bytes(image))
    else {
        log_line("warn: host .text or .rdata falls outside mapped image; skipping probe");
        return;
    };

    let initial_entropy = shannon_entropy(&text[..text.len().min(65_536)]);
    log_line(&format!(
        "sections: .text rva=0x{:x} size=0x{:x} entropy={:.3} | .rdata rva=0x{:x} size=0x{:x}",
        text_sec.virtual_address,
        text.len(),
        initial_entropy,
        rdata_sec.virtual_address,
        rdata.len()
    ));

    if !wait_for_unpack(
        text,
        text_sec.virtual_address,
        rdata,
        rdata_sec.virtual_address,
        config,
    ) {
        return;
    }

    if config.probe_redstone_surfaces || config.apply_cvar_overrides || config.mirror_game_logs {
        // Build combined anchor list covering priority cvars, diagnostics, and any user-configured cvars.
        let mut anchors: Vec<(&str, bool)> = all_probe_anchors();
        for name in config.cvars.keys() {
            if !anchors.iter().any(|(a, _)| *a == name.as_str()) {
                anchors.push((name.as_str(), true));
            }
        }

        let results = probe_anchors(
            text,
            text_sec.virtual_address,
            rdata,
            rdata_sec.virtual_address,
            &anchors,
        );

        let rdata_hits = results.iter().filter(|r| !r.string_rvas.is_empty()).count();
        let xref_hits = results.iter().filter(|r| !r.xrefs.is_empty()).count();
        log_line(&format!(
            "probe.summary: anchors={} rdata_found={} text_xrefs_found={}",
            results.len(),
            rdata_hits,
            xref_hits
        ));

        if config.probe_redstone_surfaces {
            log_probe_xrefs(&results);
        }

        if config.probe_redstone_surfaces || config.apply_cvar_overrides {
            process_cvars(
                host_base.cast::<u8>(),
                image,
                text,
                text_sec.virtual_address,
                &results,
                config,
            );
        }

        if config.mirror_game_logs {
            install_logger_hook(
                host_base.cast::<u8>(),
                text,
                text_sec.virtual_address,
                &results,
            );
        }
    }

    crate::net_hooks::install(host_base.cast::<u8>(), image, config);
}

fn log_probe_xrefs(results: &[AnchorProbe]) {
    for probe in results {
        for site in &probe.xrefs {
            log_line(&format!(
                "probe.xref: anchor={} str_rva=0x{:x} inst_rva=0x{:x} ctx={}|{}",
                probe.anchor,
                site.target_rva,
                site.instruction_rva,
                format_hex(&site.context_before),
                format_hex(&site.context_after),
            ));
        }
    }
}

fn wait_for_unpack(
    text: &[u8],
    text_rva: u32,
    rdata: &[u8],
    rdata_rva: u32,
    config: &Config,
) -> bool {
    let initial_probes = probe_anchors(text, text_rva, rdata, rdata_rva, UNPACK_PROBES);
    if initial_probes.iter().all(|p| p.string_rvas.is_empty()) {
        log_line("info: no Redstone .rdata anchors found in host process; failing open");
        return false;
    }

    let started = Instant::now();
    let timeout = Duration::from_millis(config.unpack_timeout_ms);
    let mut unpacked = initial_probes.iter().any(|p| !p.xrefs.is_empty());
    while !unpacked && started.elapsed() < timeout {
        unsafe {
            Sleep(UNPACK_POLL_MS);
        }
        let check = probe_anchors(text, text_rva, rdata, rdata_rva, UNPACK_PROBES);
        unpacked = check.iter().any(|p| !p.xrefs.is_empty());
    }

    let unpacked_entropy = shannon_entropy(&text[..text.len().min(65_536)]);
    if !unpacked {
        log_line(&format!(
            "warn: timed out after {}ms waiting for .text unpack (entropy={:.3}); failing open",
            started.elapsed().as_millis(),
            unpacked_entropy
        ));
        return false;
    }

    log_line(&format!(
        "unpack: .text ready after {}ms (entropy={:.3})",
        started.elapsed().as_millis(),
        unpacked_entropy
    ));
    true
}

fn process_cvars(
    host_base: *mut u8,
    image: &[u8],
    text: &[u8],
    text_rva: u32,
    probes: &[AnchorProbe],
    config: &Config,
) {
    let base_va = host_base as usize as u64;
    let mut discovered = 0usize;
    let mut applied = 0usize;

    for probe in probes {
        let Some(init) = probe
            .xrefs
            .iter()
            .find_map(|site| decode_cvar_init_site(text, text_rva, site.instruction_rva))
        else {
            continue;
        };
        let obj_off = init.cvar_object_rva as usize;
        let Some(obj_bytes) = image.get(obj_off..obj_off + 0x40) else {
            continue;
        };
        let vtable_va = u64::from_le_bytes(obj_bytes[0..8].try_into().unwrap());
        let kind = parse_rtti_type_name(image, base_va, vtable_va)
            .and_then(|rtti| CvarKind::from_rtti_name(&rtti));
        let ready = kind.is_some() && verify_cvar_object_name(obj_bytes, &probe.anchor);
        if !ready {
            // CRT dynamic initializers may lag behind .text unpack on slower starts;
            // defer configured overrides so `ensure_cvar_overrides` retries at bind/GetAdaptersInfo.
            if config.apply_cvar_overrides
                && let Some(override_val) = config.cvars.get(&probe.anchor)
            {
                let pending = PENDING_CVARS.get_or_init(|| Mutex::new(Vec::new()));
                if let Ok(mut guard) = pending.lock() {
                    guard.push(PendingCvar {
                        name: probe.anchor.clone(),
                        obj_off,
                        value: override_val.clone(),
                    });
                }
            }
            if vtable_va != 0 {
                log_line(&format!(
                    "warn: cvar {} at obj_rva=0x{:x} failed live RTTI/name verification; deferring",
                    probe.anchor, init.cvar_object_rva
                ));
            }
            continue;
        }
        let kind = kind.unwrap();

        discovered += 1;
        let obj_ptr = unsafe { host_base.add(obj_off) };
        let stock_desc = read_cvar_display(obj_ptr, kind);
        log_line(&format!(
            "cvar.live: {} ({}) obj_rva=0x{:x} stock={}",
            probe.anchor,
            kind.as_str(),
            init.cvar_object_rva,
            stock_desc
        ));

        if !config.apply_cvar_overrides {
            continue;
        }
        let Some(override_val) = config.cvars.get(&probe.anchor) else {
            continue;
        };

        if apply_cvar_value(obj_ptr, &probe.anchor, kind, &stock_desc, override_val) {
            applied += 1;
            let list = APPLIED_CVARS.get_or_init(|| Mutex::new(Vec::new()));
            if let Ok(mut guard) = list.lock() {
                guard.push(ManagedCvar {
                    name: probe.anchor.clone(),
                    obj_ptr: obj_ptr as usize,
                    kind,
                    value: override_val.clone(),
                });
            }
        }
    }

    log_line(&format!(
        "cvar.summary: discovered={discovered} applied={applied}"
    ));
}

/// Re-verifies all configured Redstone cvar overrides right before networking begins,
/// re-applying any values that the game's startup `game.cfg` or reset pass overwrote.
pub(crate) fn ensure_cvar_overrides(trigger: &str) {
    // Finish any CVar overrides whose CRT constructors had not completed during early attach.
    if let (Some(pending_lock), Some(&(base_addr, image_len))) =
        (PENDING_CVARS.get(), HOST_IMAGE_BOUNDS.get())
        && let Ok(mut pending) = pending_lock.lock()
        && !pending.is_empty()
    {
        let host_base = base_addr as *mut u8;
        let base_va = base_addr as u64;
        let image = unsafe { std::slice::from_raw_parts(host_base.cast_const(), image_len) };
        let mut remaining = Vec::new();
        for entry in pending.drain(..) {
            let resolved = image
                .get(entry.obj_off..entry.obj_off + 0x40)
                .and_then(|b| {
                    let vtable_va = u64::from_le_bytes(b[0..8].try_into().unwrap());
                    let kind = parse_rtti_type_name(image, base_va, vtable_va)
                        .and_then(|rtti| CvarKind::from_rtti_name(&rtti))?;
                    verify_cvar_object_name(b, &entry.name).then_some(kind)
                });
            if let Some(kind) = resolved {
                let obj_ptr = unsafe { host_base.add(entry.obj_off) };
                let stock_desc = read_cvar_display(obj_ptr, kind);
                if apply_cvar_value(obj_ptr, &entry.name, kind, &stock_desc, &entry.value) {
                    log_line(&format!(
                        "cvar.deferred_applied: trigger={trigger} name={} -> {}",
                        entry.name, entry.value
                    ));
                    let list = APPLIED_CVARS.get_or_init(|| Mutex::new(Vec::new()));
                    if let Ok(mut guard) = list.lock() {
                        guard.push(ManagedCvar {
                            name: entry.name,
                            obj_ptr: obj_ptr as usize,
                            kind,
                            value: entry.value,
                        });
                    }
                }
            } else {
                remaining.push(entry);
            }
        }
        *pending = remaining;
    }

    let Some(list) = APPLIED_CVARS.get() else {
        return;
    };
    let Ok(guard) = list.lock() else {
        return;
    };
    let mut reapplied = 0usize;
    for entry in guard.iter() {
        let obj_ptr = entry.obj_ptr as *mut u8;
        if !cvar_matches_value(obj_ptr, entry.kind, &entry.value) {
            let current = read_cvar_display(obj_ptr, entry.kind);
            if apply_cvar_value(obj_ptr, &entry.name, entry.kind, &current, &entry.value) {
                log_line(&format!(
                    "cvar.reapplied: trigger={trigger} name={} was={current} -> {}",
                    entry.name, entry.value
                ));
                reapplied += 1;
            }
        }
    }
    if reapplied > 0 {
        log_line(&format!(
            "cvar.reapply_summary: trigger={trigger} reapplied={reapplied}"
        ));
    }
}

#[allow(clippy::cast_possible_truncation)]
fn cvar_matches_value(obj_ptr: *const u8, kind: CvarKind, expected: &CvarValue) -> bool {
    unsafe {
        let val_ptr = obj_ptr.add(0x28);
        match (kind, expected) {
            (CvarKind::Bool, CvarValue::Bool(v)) => (*val_ptr != 0) == *v,
            (CvarKind::Int32, CvarValue::Int(v)) => {
                i32::try_from(*v).is_ok_and(|v32| val_ptr.cast::<i32>().read_unaligned() == v32)
            }
            (CvarKind::Float32, CvarValue::Float(v)) => {
                (val_ptr.cast::<f32>().read_unaligned() - (*v as f32)).abs() < f32::EPSILON
            }
            (CvarKind::Float32, CvarValue::Int(v)) => {
                #[allow(clippy::cast_precision_loss)]
                let expected_f = *v as f32;
                (val_ptr.cast::<f32>().read_unaligned() - expected_f).abs() < f32::EPSILON
            }
            _ => true,
        }
    }
}

fn verify_cvar_object_name(obj_bytes: &[u8], expected: &str) -> bool {
    let name_len = usize::try_from(u64::from_le_bytes(obj_bytes[8..16].try_into().unwrap()))
        .unwrap_or(usize::MAX);
    if name_len != expected.len() {
        return false;
    }
    let name_ptr = usize::try_from(u64::from_le_bytes(obj_bytes[16..24].try_into().unwrap()))
        .unwrap_or(0) as *const u8;
    if name_ptr.is_null() {
        return false;
    }
    let live_name = unsafe { std::slice::from_raw_parts(name_ptr, name_len) };
    live_name == expected.as_bytes()
}

fn read_cvar_display(obj_ptr: *const u8, kind: CvarKind) -> String {
    unsafe {
        let val_ptr = obj_ptr.add(0x28);
        match kind {
            CvarKind::Bool => format!("{}", *val_ptr != 0),
            CvarKind::Int32 => format!("{}", val_ptr.cast::<i32>().read_unaligned()),
            CvarKind::Float32 => format!("{}", val_ptr.cast::<f32>().read_unaligned()),
            CvarKind::String => {
                let len = usize::try_from(val_ptr.cast::<u64>().read_unaligned()).unwrap_or(0);
                let ptr = usize::try_from(val_ptr.add(8).cast::<u64>().read_unaligned())
                    .unwrap_or(0) as *const u8;
                if ptr.is_null() || len > 512 {
                    "<unreadable>".to_owned()
                } else {
                    let s = std::slice::from_raw_parts(ptr, len);
                    format!("{:?}", String::from_utf8_lossy(s))
                }
            }
        }
    }
}

#[allow(clippy::cast_possible_truncation)]
fn apply_cvar_value(
    obj_ptr: *mut u8,
    name: &str,
    kind: CvarKind,
    stock_desc: &str,
    value: &CvarValue,
) -> bool {
    unsafe {
        let val_ptr = obj_ptr.add(0x28);
        match (kind, value) {
            (CvarKind::Bool, CvarValue::Bool(v)) => {
                let b = u8::from(*v);
                // Write both slots (+0x28 default/live and +0x29 live/default).
                val_ptr.write(b);
                val_ptr.add(1).write(b);
                log_line(&format!("cvar.applied: {name} (bool) {stock_desc} -> {v}"));
                true
            }
            (CvarKind::Int32, CvarValue::Int(v)) => {
                if let Ok(v32) = i32::try_from(*v) {
                    // Write both +0x28 and +0x2c so both current and default slots carry the override.
                    val_ptr.cast::<i32>().write_unaligned(v32);
                    val_ptr.add(4).cast::<i32>().write_unaligned(v32);
                    log_line(&format!("cvar.applied: {name} (i32) {stock_desc} -> {v32}"));
                    true
                } else {
                    log_line(&format!(
                        "warn: cvar {name} value {v} out of i32 range; skipping"
                    ));
                    false
                }
            }
            (CvarKind::Float32, CvarValue::Float(v)) => {
                let f = *v as f32;
                val_ptr.cast::<f32>().write_unaligned(f);
                val_ptr.add(4).cast::<f32>().write_unaligned(f);
                log_line(&format!("cvar.applied: {name} (f32) {stock_desc} -> {f}"));
                true
            }
            (CvarKind::Float32, CvarValue::Int(v)) => {
                #[allow(clippy::cast_precision_loss)]
                let f = *v as f32;
                val_ptr.cast::<f32>().write_unaligned(f);
                val_ptr.add(4).cast::<f32>().write_unaligned(f);
                log_line(&format!("cvar.applied: {name} (f32) {stock_desc} -> {f}"));
                true
            }
            (CvarKind::String, _) => {
                log_line(&format!(
                    "info: cvar {name} is a string cvar (stock={stock_desc}); runtime string overrides are not supported; skipping"
                ));
                false
            }
            _ => {
                log_line(&format!(
                    "warn: cvar {name} expects {} (stock={stock_desc}), config has {value}; skipping",
                    kind.as_str()
                ));
                false
            }
        }
    }
}

fn install_logger_hook(host_base: *mut u8, text: &[u8], text_rva: u32, probes: &[AnchorProbe]) {
    let Some(vsnprintf) = resolve_vsnprintf() else {
        log_line("warn: failed to resolve _vsnprintf from CRT; skipping game log hook");
        return;
    };
    VSNPRINTF_FN.store(vsnprintf, Ordering::Release);

    let log_anchors = [
        "Session DisconnectPeer() called",
        "Session DisconnectChannel() called",
        "MR2/LegacyLog",
        "NatInfo: type %d",
        "OnNodeDisconnected:",
        "JIP node [%d/%d] has been disconnected",
        "Disconnect client '%u' from mesh network",
        "Replication time wrapped.",
    ];
    let mut log_v_target: Option<(u32, usize)> = None;
    let mut log_printf_wrapper_rva: Option<u32> = None;
    let mut log_printf_sites: Vec<(u32, u32)> = Vec::new();
    let mut binary_log_target: Option<(u32, usize)> = None;

    for anchor_name in log_anchors {
        let Some(probe) = probes.iter().find(|p| p.anchor == anchor_name) else {
            continue;
        };
        for site in &probe.xrefs {
            // Start after the 7-byte LEA instruction so a 0xE8 byte in its displacement is never
            // mistaken for a `call rel32`.
            let Some((call_rva, call_target)) =
                find_next_call_target(text, text_rva, site.instruction_rva.wrapping_add(7), 32)
            else {
                continue;
            };
            if let Some(found) = decode_log_v_from_wrapper(text, text_rva, call_target) {
                log_printf_sites.push((site.instruction_rva, call_rva));
                if log_v_target.is_none() {
                    log_v_target = Some(found);
                    log_printf_wrapper_rva = Some(call_target);
                }
            }
            if binary_log_target.is_none()
                && let Some(found) = validate_log_b_prologue(text, text_rva, call_target)
            {
                binary_log_target = Some(found);
            }
        }
    }

    let mut log_v_installed = false;
    if let Some((log_v_rva, stolen_len)) = log_v_target {
        let target_ptr = unsafe { host_base.add(log_v_rva as usize) };
        let detour_ptr = (detour_log_v as *const ()).cast::<u8>();
        if let Some(hook) =
            unsafe { InlineHook::install(target_ptr, detour_ptr, stolen_len, &ORIG_LOG_V) }
        {
            let _ = LOG_HOOK.set(InstalledHook(hook));
            log_v_installed = true;
            log_line(&format!(
                "hook.installed: game log_v rva=0x{log_v_rva:x} stolen={stolen_len}"
            ));
        } else {
            log_line(&format!(
                "warn: failed to install inline hook on log_v at rva=0x{log_v_rva:x}"
            ));
        }
    } else {
        log_line("info: game log_v target did not match expected signature; skipping log_v hook");
    }

    if log_v_installed {
        disable_binary_logger_gate(
            host_base,
            text,
            text_rva,
            &log_printf_sites,
            log_printf_wrapper_rva,
            log_v_target.map(|(rva, _)| rva),
            binary_log_target.map(|(rva, _)| rva),
        );
    }

    if !BINARY_LOGGER_DISABLED.load(Ordering::Acquire) {
        if let Some((binary_log_rva, stolen_len)) = binary_log_target {
            let target_ptr = unsafe { host_base.add(binary_log_rva as usize) };
            let detour_ptr = (detour_log_b as *const ()).cast::<u8>();
            if let Some(hook) =
                unsafe { InlineHook::install(target_ptr, detour_ptr, stolen_len, &ORIG_LOG_B) }
            {
                let _ = LOG_B_HOOK.set(InstalledHook(hook));
                log_line(&format!(
                    "hook.installed: game log_b rva=0x{binary_log_rva:x} stolen={stolen_len}"
                ));
            } else {
                log_line(&format!(
                    "warn: failed to install inline hook on log_b at rva=0x{binary_log_rva:x}"
                ));
            }
        } else {
            log_line(
                "info: game log_b target did not match expected signature; skipping log_b hook",
            );
        }
    }
}

fn disable_binary_logger_gate(
    host_base: *mut u8,
    text: &[u8],
    text_rva: u32,
    log_printf_sites: &[(u32, u32)],
    log_printf_wrapper_rva: Option<u32>,
    log_v_rva: Option<u32>,
    binary_log_rva: Option<u32>,
) {
    let excluded: Vec<u32> = [log_printf_wrapper_rva, log_v_rva, binary_log_rva]
        .into_iter()
        .flatten()
        .collect();
    let Some(gate_rva) = find_binary_logger_gate(text, text_rva, log_printf_sites, &excluded)
    else {
        log_line(&format!(
            "info: binlog_gate not resolved across {} log_printf sites; falling back to log_b",
            log_printf_sites.len()
        ));
        return;
    };

    let gate_off = usize::try_from(gate_rva.saturating_sub(text_rva)).unwrap_or(0);
    let sample_end = gate_off.saturating_add(16).min(text.len());
    let gate_hex = text.get(gate_off..sample_end).map_or_default(format_hex);
    let gate_ptr = unsafe { host_base.add(gate_rva as usize) };
    // Set before patching so the very first redirected `log_v` call skips `orig_log_v`.
    BINARY_LOGGER_DISABLED.store(true, Ordering::Release);
    if let Some(patch) = unsafe { ReturnFalsePatch::install(gate_ptr) } {
        let _ = BINLOG_GATE_PATCH.set(InstalledPatch(patch));
        log_line(&format!(
            "hook.installed: game binlog_gate rva=0x{gate_rva:x} sites={} orig={gate_hex}",
            log_printf_sites.len()
        ));
    } else {
        BINARY_LOGGER_DISABLED.store(false, Ordering::Release);
        log_line(&format!(
            "warn: failed to patch binlog_gate at rva=0x{gate_rva:x} orig={gate_hex}; falling back to log_b"
        ));
    }
}

fn resolve_vsnprintf() -> Option<*mut c_void> {
    for dll in [b"ucrtbase.dll\0".as_slice(), b"msvcrt.dll\0".as_slice()] {
        let module = unsafe { LoadLibraryA(dll.as_ptr()) };
        if module.is_null() {
            continue;
        }
        for sym in [b"vsnprintf\0".as_slice(), b"_vsnprintf\0".as_slice()] {
            if let Some(proc) = unsafe { GetProcAddress(module, sym.as_ptr()) } {
                return Some(proc as *const () as *mut c_void);
            }
        }
    }
    None
}

unsafe extern "system" fn detour_log_v(
    ctx: *mut c_void,
    level: u32,
    category: *const c_char,
    tag: *const c_char,
    fmt: *const c_char,
    va_ptr: *const *const c_void,
) {
    let mirror_all = MIRROR_ALL_CATEGORIES.load(Ordering::Relaxed);
    let cat_bytes = if category.is_null() {
        b"-".as_slice()
    } else {
        unsafe { CStr::from_ptr(category).to_bytes() }
    };

    if should_mirror_log(level, cat_bytes, mirror_all) && !fmt.is_null() && !va_ptr.is_null() {
        let reentrant = IN_LOG_DETOUR.with(|flag| {
            if flag.get() {
                true
            } else {
                flag.set(true);
                false
            }
        });

        if !reentrant {
            let cat_str = String::from_utf8_lossy(cat_bytes);
            let formatted = unsafe { format_with_vsnprintf(fmt, *va_ptr) };
            let trimmed = formatted.trim_end_matches(['\r', '\n']);
            if !trimmed.is_empty() {
                log_line(&format!("game[L{level} {cat_str}] {trimmed}"));
            }
            IN_LOG_DETOUR.with(|flag| flag.set(false));
        }
    }

    // When netrunner disabled the release binary logger, standard LOG(...) calls pass ctx=NULL
    // and would not have executed orig_log_v on stock builds; skip forwarding so release text
    // sinks are neither risked nor flooded.
    if BINARY_LOGGER_DISABLED.load(Ordering::Acquire) && ctx.is_null() {
        return;
    }

    let orig_ptr = ORIG_LOG_V.load(Ordering::Acquire);
    if !orig_ptr.is_null() {
        let orig: FnLogV = unsafe { std::mem::transmute(orig_ptr) };
        unsafe {
            orig(ctx, level, category, tag, fmt, va_ptr);
        }
    }
}

unsafe extern "system" fn detour_log_b(
    logger: *mut c_void,
    level: u32,
    category: *const c_char,
    tag: *const c_char,
    fmt: *const c_char,
    out_record: *mut c_void,
) {
    let mirror_all = MIRROR_ALL_CATEGORIES.load(Ordering::Relaxed);
    let cat_bytes = if category.is_null() {
        b"-".as_slice()
    } else {
        unsafe { CStr::from_ptr(category).to_bytes() }
    };

    if should_mirror_log(level, cat_bytes, mirror_all) && !fmt.is_null() {
        let reentrant = IN_LOG_DETOUR.with(|flag| {
            if flag.get() {
                true
            } else {
                flag.set(true);
                false
            }
        });

        if !reentrant {
            let cat_str = String::from_utf8_lossy(cat_bytes);
            let fmt_str = unsafe { cstr_lossy(fmt) };
            let trimmed = fmt_str.trim_end_matches(['\r', '\n']);
            if !trimmed.is_empty() {
                log_line(&format!("game.b[L{level} {cat_str}] {trimmed}"));
            }
            IN_LOG_DETOUR.with(|flag| flag.set(false));
        }
    }

    let orig_ptr = ORIG_LOG_B.load(Ordering::Acquire);
    if !orig_ptr.is_null() {
        let orig: FnLogB = unsafe { std::mem::transmute(orig_ptr) };
        unsafe {
            orig(logger, level, category, tag, fmt, out_record);
        }
    }
}

unsafe fn cstr_lossy(ptr: *const c_char) -> String {
    if ptr.is_null() {
        return "-".to_owned();
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned()
}

unsafe fn format_with_vsnprintf(fmt: *const c_char, va: *const c_void) -> String {
    let raw = VSNPRINTF_FN.load(Ordering::Acquire);
    if raw.is_null() {
        return unsafe { cstr_lossy(fmt) };
    }
    let vsnprintf: FnVsnprintf = unsafe { std::mem::transmute(raw) };
    let mut buf = [0u8; 1024];
    let n = unsafe { vsnprintf(buf.as_mut_ptr().cast::<c_char>(), buf.len() - 1, fmt, va) };
    buf[buf.len() - 1] = 0;
    if n < 0 {
        // MSVC `_vsnprintf` returns -1 when truncating while still filling `buf`.
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len() - 1);
        if end > 0 {
            return String::from_utf8_lossy(&buf[..end]).into_owned();
        }
        return unsafe { cstr_lossy(fmt) };
    }
    let len = usize::try_from(n).unwrap_or(0).min(buf.len() - 1);
    String::from_utf8_lossy(&buf[..len]).into_owned()
}

fn load_config(dir: &Path) -> (Config, String) {
    let path = dir.join("netrunner.toml");
    let Ok(file) = File::open(&path) else {
        return (
            Config::default(),
            format!(
                "config: {} not found; using built-in defaults",
                path.display()
            ),
        );
    };

    let mut bytes = Vec::new();
    let mut limited = file.take((MAX_CONFIG_BYTES + 1) as u64);
    if let Err(err) = limited.read_to_end(&mut bytes) {
        return (
            Config::default(),
            format!(
                "warn: failed to read {}: {err}; using defaults",
                path.display()
            ),
        );
    }

    match Config::from_bytes(&bytes) {
        Ok(cfg) => (cfg, format!("config: loaded {}", path.display())),
        Err(err) => (
            Config::default(),
            format!("warn: invalid {}: {err}; using defaults", path.display()),
        ),
    }
}

fn module_directory(module: HMODULE) -> Option<PathBuf> {
    let mut buf = [0u16; 1024];
    let len = unsafe { GetModuleFileNameW(module, buf.as_mut_ptr(), 1024) } as usize;
    if len == 0 || len >= buf.len() {
        return None;
    }
    let full = String::from_utf16_lossy(&buf[..len]);
    PathBuf::from(full).parent().map(Path::to_path_buf)
}

fn format_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub(crate) fn log_line(msg: &str) {
    if let Some(lock) = GLOBAL_LOG.get()
        && let Ok(mut logger) = lock.lock()
    {
        logger.line(msg);
    }
}

pub(crate) fn flush_log() {
    if let Some(lock) = GLOBAL_LOG.get()
        && let Ok(mut logger) = lock.lock()
    {
        logger.flush();
    }
}

/// Best-effort non-blocking flush safe to invoke during `DLL_PROCESS_DETACH` under the loader lock.
pub(crate) fn flush_log_nonblocking() {
    if let Some(lock) = GLOBAL_LOG.get()
        && let Ok(mut logger) = lock.try_lock()
    {
        logger.flush();
    }
}

struct Logger {
    started: Instant,
    inner: BoundedLogger<File>,
}

impl Logger {
    fn open(path: &Path, max_bytes: usize) -> Self {
        let file = if max_bytes == 0 {
            None
        } else {
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(path)
                .ok()
        };
        Self {
            started: Instant::now(),
            inner: BoundedLogger::new(file, max_bytes),
        }
    }

    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn line(&mut self, msg: &str) {
        let ms = self.elapsed_ms();
        self.inner.write_line(ms, msg);
    }

    fn flush(&mut self) {
        let ms = self.elapsed_ms();
        self.inner.flush(ms);
    }
}

struct ReadySignalGuard;

impl Drop for ReadySignalGuard {
    fn drop(&mut self) {
        unsafe {
            let pid = GetCurrentProcessId();
            let mut name: Vec<u16> = format!("Local\\NetrunnerPhase1Ready_{pid}\0")
                .encode_utf16()
                .collect();
            // Intentionally keep the manual-reset event handle open for the process lifetime so
            // any caller that opens it after worker completion still observes the signaled state.
            let handle = CreateEventW(std::ptr::null(), 1, 0, name.as_mut_ptr());
            if !handle.is_null() {
                SetEvent(handle);
            }
        }
    }
}
