use std::cell::Cell;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use netrunner_core::config::{Config, CvarValue, MAX_CONFIG_BYTES};
use netrunner_core::pe::{PeLayout, parse_rtti_type_name};
use netrunner_core::redstone::{CvarKind, UNPACK_PROBES, all_probe_anchors, should_mirror_log};
use netrunner_core::scanner::{
    AnchorProbe, decode_cvar_init_site, decode_log_v_from_wrapper, find_next_call_target,
    probe_anchors, shannon_entropy,
};
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleFileNameW, GetModuleHandleW, GetProcAddress, LoadLibraryA,
};
use windows_sys::Win32::System::Threading::{CreateEventW, GetCurrentProcessId, SetEvent, Sleep};

use crate::hook::InlineHook;

const UNPACK_POLL_MS: u32 = 10;

type FnLogV = unsafe extern "system" fn(
    *mut c_void,
    u32,
    *const c_char,
    *const c_char,
    *const c_char,
    *const *const c_void,
);
type FnVsnprintf = unsafe extern "C" fn(*mut c_char, usize, *const c_char, *const c_void) -> c_int;

struct InstalledHook(#[allow(dead_code)] InlineHook);
// Installed once on the initialization thread and kept alive for the lifetime of the process.
unsafe impl Send for InstalledHook {}
unsafe impl Sync for InstalledHook {}

static GLOBAL_LOG: OnceLock<Mutex<Logger>> = OnceLock::new();
static LOG_HOOK: OnceLock<InstalledHook> = OnceLock::new();
static ORIG_LOG_V: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static VSNPRINTF_FN: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static MIRROR_ALL_CATEGORIES: AtomicBool = AtomicBool::new(false);

thread_local! {
    static IN_LOG_DETOUR: Cell<bool> = const { Cell::new(false) };
}

pub fn run(self_module: HMODULE) {
    let _ready = ReadySignalGuard;
    let dll_dir = module_directory(self_module).unwrap_or_else(|| PathBuf::from("."));
    let (config, config_note) = load_config(&dll_dir);

    let log_path = dll_dir.join(&config.log_file);
    let _ = GLOBAL_LOG.set(Mutex::new(Logger::open(&log_path)));
    MIRROR_ALL_CATEGORIES.store(config.mirror_all_categories, Ordering::Relaxed);

    log_line(&format!(
        "netrunner v{} attached (dir={})",
        env!("CARGO_PKG_VERSION"),
        dll_dir.display()
    ));
    log_line(&config_note);

    if !config.enabled {
        log_line("netrunner: disabled by configuration; leaving game untouched");
        log_line("netrunner: phase1 initialization complete");
        return;
    }

    log_line(&format!(
        "config: probe_redstone_surfaces={} apply_cvar_overrides={} mirror_game_logs={} mirror_all_categories={} prefer_virtual_lan={} unpack_timeout_ms={} cvars={}",
        config.probe_redstone_surfaces,
        config.apply_cvar_overrides,
        config.mirror_game_logs,
        config.mirror_all_categories,
        config.prefer_virtual_lan,
        config.unpack_timeout_ms,
        config.cvars.len()
    ));
    for (name, value) in &config.cvars {
        log_line(&format!("cvar.configured: {name} = {value}"));
    }

    if config.probe_redstone_surfaces || config.apply_cvar_overrides || config.mirror_game_logs {
        inspect_and_instrument_host(&config);
    }

    log_line("netrunner: phase1 initialization complete");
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

    process_cvars(
        host_base.cast::<u8>(),
        image,
        text,
        text_sec.virtual_address,
        &results,
        config,
    );

    if config.mirror_game_logs {
        install_logger_hook(
            host_base.cast::<u8>(),
            text,
            text_sec.virtual_address,
            &results,
        );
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
        let Some(site) = probe.xrefs.first() else {
            continue;
        };
        let Some(init) = decode_cvar_init_site(text, text_rva, site.instruction_rva) else {
            continue;
        };
        let obj_off = init.cvar_object_rva as usize;
        let Some(obj_bytes) = image.get(obj_off..obj_off + 0x40) else {
            continue;
        };
        let vtable_va = u64::from_le_bytes(obj_bytes[0..8].try_into().unwrap());
        let Some(rtti) = parse_rtti_type_name(image, base_va, vtable_va) else {
            log_line(&format!(
                "warn: cvar {} at obj_rva=0x{:x} has unrecognized RTTI; skipping",
                probe.anchor, init.cvar_object_rva
            ));
            continue;
        };
        let Some(kind) = CvarKind::from_rtti_name(&rtti) else {
            log_line(&format!(
                "info: cvar {} at obj_rva=0x{:x} has unsupported RTTI {rtti}; skipping",
                probe.anchor, init.cvar_object_rva
            ));
            continue;
        };

        // Integrity check: verify the live apCFG_VAR object's embedded name matches the anchor.
        if !verify_cvar_object_name(obj_bytes, &probe.anchor) {
            log_line(&format!(
                "warn: cvar {} at obj_rva=0x{:x} failed live name verification; skipping",
                probe.anchor, init.cvar_object_rva
            ));
            continue;
        }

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
        }
    }

    log_line(&format!(
        "cvar.summary: discovered={discovered} applied={applied}"
    ));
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
                val_ptr.write(u8::from(*v));
                log_line(&format!("cvar.applied: {name} (bool) {stock_desc} -> {v}"));
                true
            }
            (CvarKind::Int32, CvarValue::Int(v)) => {
                if let Ok(v32) = i32::try_from(*v) {
                    val_ptr.cast::<i32>().write_unaligned(v32);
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
                log_line(&format!("cvar.applied: {name} (f32) {stock_desc} -> {f}"));
                true
            }
            (CvarKind::Float32, CvarValue::Int(v)) => {
                #[allow(clippy::cast_precision_loss)]
                let f = *v as f32;
                val_ptr.cast::<f32>().write_unaligned(f);
                log_line(&format!("cvar.applied: {name} (f32) {stock_desc} -> {f}"));
                true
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
        "MR2/LegacyLog",
        "NatInfo: type %d",
    ];
    let mut target: Option<(u32, usize)> = None;
    'outer: for anchor_name in log_anchors {
        let Some(probe) = probes.iter().find(|p| p.anchor == anchor_name) else {
            continue;
        };
        for site in &probe.xrefs {
            if let Some((_, wrapper_rva)) =
                find_next_call_target(text, text_rva, site.instruction_rva, 32)
                && let Some(found) = decode_log_v_from_wrapper(text, text_rva, wrapper_rva)
            {
                target = Some(found);
                break 'outer;
            }
        }
    }

    let Some((log_v_rva, stolen_len)) = target else {
        log_line("info: game log_v target did not match expected signature; skipping log hook");
        return;
    };

    let target_ptr = unsafe { host_base.add(log_v_rva as usize) };
    let detour_ptr = (detour_log_v as *const ()).cast::<u8>();
    let Some(hook) = (unsafe { InlineHook::install(target_ptr, detour_ptr, stolen_len) }) else {
        log_line(&format!(
            "warn: failed to install inline hook on log_v at rva=0x{log_v_rva:x}"
        ));
        return;
    };

    ORIG_LOG_V.store(
        hook.trampoline().cast_mut().cast::<c_void>(),
        Ordering::Release,
    );
    let _ = LOG_HOOK.set(InstalledHook(hook));
    log_line(&format!(
        "hook.installed: game log_v rva=0x{log_v_rva:x} stolen={stolen_len}"
    ));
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
    let reentrant = IN_LOG_DETOUR.with(|flag| {
        if flag.get() {
            true
        } else {
            flag.set(true);
            false
        }
    });

    if !reentrant {
        let cat_str = unsafe { cstr_lossy(category) };
        let mirror_all = MIRROR_ALL_CATEGORIES.load(Ordering::Relaxed);
        if should_mirror_log(level, &cat_str, mirror_all) && !fmt.is_null() && !va_ptr.is_null() {
            let formatted = unsafe { format_with_vsnprintf(fmt, *va_ptr) };
            let trimmed = formatted.trim_end_matches(['\r', '\n']);
            if !trimmed.is_empty() {
                log_line(&format!("game[L{level} {cat_str}] {trimmed}"));
            }
        }
        IN_LOG_DETOUR.with(|flag| flag.set(false));
    }

    let orig_ptr = ORIG_LOG_V.load(Ordering::Acquire);
    if !orig_ptr.is_null() {
        let orig: FnLogV = unsafe { std::mem::transmute(orig_ptr) };
        unsafe {
            orig(ctx, level, category, tag, fmt, va_ptr);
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
    if n < 0 {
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

struct Logger {
    started: Instant,
    file: Option<File>,
}

impl Logger {
    fn open(path: &Path) -> Self {
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
            .ok();
        Self {
            started: Instant::now(),
            file,
        }
    }

    fn line(&mut self, msg: &str) {
        if let Some(file) = self.file.as_mut() {
            let ms = self.started.elapsed().as_millis();
            let _ = writeln!(file, "[+{ms:06}ms] {msg}");
            let _ = file.flush();
        }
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
