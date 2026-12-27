use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use netrunner_core::config::{Config, MAX_CONFIG_BYTES};
use netrunner_core::pe::PeLayout;
use netrunner_core::redstone::{UNPACK_PROBES, all_probe_anchors};
use netrunner_core::scanner::{probe_anchors, shannon_entropy};
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::{GetModuleFileNameW, GetModuleHandleW};
use windows_sys::Win32::System::Threading::{CreateEventW, GetCurrentProcessId, SetEvent, Sleep};

const UNPACK_POLL_MS: u32 = 10;

pub fn run(self_module: HMODULE) {
    let _ready = ReadySignalGuard;
    let dll_dir = module_directory(self_module).unwrap_or_else(|| PathBuf::from("."));
    let (config, config_note) = load_config(&dll_dir);

    let log_path = dll_dir.join(&config.log_file);
    let mut log = Logger::open(&log_path);

    log.line(&format!(
        "netrunner v{} attached (dir={})",
        env!("CARGO_PKG_VERSION"),
        dll_dir.display()
    ));
    log.line(&config_note);

    if !config.enabled {
        log.line("netrunner: disabled by configuration; leaving game untouched");
        log.line("netrunner: phase1 initialization complete");
        return;
    }

    log.line(&format!(
        "config: probe_redstone_surfaces={} prefer_virtual_lan={} unpack_timeout_ms={} cvars={}",
        config.probe_redstone_surfaces,
        config.prefer_virtual_lan,
        config.unpack_timeout_ms,
        config.cvars.len()
    ));
    for (name, value) in &config.cvars {
        log.line(&format!("cvar.configured: {name} = {value}"));
    }

    if config.probe_redstone_surfaces {
        inspect_host_module(&config, &mut log);
    }

    log.line("netrunner: phase1 initialization complete");
}

fn inspect_host_module(config: &Config, log: &mut Logger) {
    let host_base = unsafe { GetModuleHandleW(std::ptr::null()) };
    if host_base.is_null() {
        log.line("warn: GetModuleHandleW(NULL) returned null; skipping host inspection");
        return;
    }

    // Read the first 4096 bytes for PE headers before forming the full image slice.
    let header_bytes = unsafe { std::slice::from_raw_parts(host_base.cast::<u8>(), 4096) };
    let layout = match PeLayout::parse(header_bytes) {
        Ok(layout) => layout,
        Err(err) => {
            log.line(&format!("warn: failed to parse host PE headers: {err}"));
            return;
        }
    };

    log.line(&format!(
        "host: base=0x{:016x} image_size=0x{:x} entry_rva=0x{:x} sections={}",
        host_base as usize,
        layout.image_size,
        layout.entry_point_rva,
        layout.sections.len()
    ));

    let (Some(text_sec), Some(rdata_sec)) = (layout.section(".text"), layout.section(".rdata"))
    else {
        log.line("warn: host module missing .text or .rdata section; skipping probe");
        return;
    };

    let image_len = usize::try_from(layout.image_size).unwrap_or(0);
    let image = unsafe { std::slice::from_raw_parts(host_base.cast::<u8>(), image_len) };
    let (Some(text), Some(rdata)) = (text_sec.mapped_bytes(image), rdata_sec.mapped_bytes(image))
    else {
        log.line("warn: host .text or .rdata falls outside mapped image; skipping probe");
        return;
    };

    let initial_entropy = shannon_entropy(&text[..text.len().min(65_536)]);
    log.line(&format!(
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
        log,
    ) {
        return;
    }

    log_anchor_probes(
        text,
        text_sec.virtual_address,
        rdata,
        rdata_sec.virtual_address,
        log,
    );
}

fn wait_for_unpack(
    text: &[u8],
    text_rva: u32,
    rdata: &[u8],
    rdata_rva: u32,
    config: &Config,
    log: &mut Logger,
) -> bool {
    let initial_probes = probe_anchors(text, text_rva, rdata, rdata_rva, UNPACK_PROBES);
    if initial_probes.iter().all(|p| p.string_rvas.is_empty()) {
        log.line("info: no Redstone .rdata anchors found in host process; failing open");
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
        log.line(&format!(
            "warn: timed out after {}ms waiting for .text unpack (entropy={:.3}); failing open",
            started.elapsed().as_millis(),
            unpacked_entropy
        ));
        return false;
    }

    log.line(&format!(
        "unpack: .text ready after {}ms (entropy={:.3})",
        started.elapsed().as_millis(),
        unpacked_entropy
    ));
    true
}

fn log_anchor_probes(text: &[u8], text_rva: u32, rdata: &[u8], rdata_rva: u32, log: &mut Logger) {
    let anchors = all_probe_anchors();
    let results = probe_anchors(text, text_rva, rdata, rdata_rva, &anchors);

    let rdata_hits = results.iter().filter(|r| !r.string_rvas.is_empty()).count();
    let xref_hits = results.iter().filter(|r| !r.xrefs.is_empty()).count();
    log.line(&format!(
        "probe.summary: anchors={} rdata_found={} text_xrefs_found={}",
        results.len(),
        rdata_hits,
        xref_hits
    ));

    for probe in &results {
        for site in &probe.xrefs {
            log.line(&format!(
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
