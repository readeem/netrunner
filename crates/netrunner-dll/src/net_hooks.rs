use std::ffi::{c_int, c_void};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use netrunner_core::config::Config;
use netrunner_core::network::{Ipv4Cidr, UdpTelemetry, rank_adapter};
use windows_sys::Win32::NetworkManagement::IpHelper::IP_ADAPTER_INFO;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, LPWSAOVERLAPPED_COMPLETION_ROUTINE, SOCKADDR, SOCKADDR_IN, SOCKET, WSABUF,
};
use windows_sys::Win32::System::IO::OVERLAPPED;

use crate::iat::install_iat_hook;
use crate::runtime::{ensure_cvar_overrides, log_line};

const MAX_ADAPTERS: usize = 64;

type FnGetAdaptersInfo = unsafe extern "system" fn(*mut IP_ADAPTER_INFO, *mut u32) -> u32;
type FnBind = unsafe extern "system" fn(SOCKET, *const SOCKADDR, c_int) -> c_int;
type FnSendTo =
    unsafe extern "system" fn(SOCKET, *const u8, c_int, c_int, *const SOCKADDR, c_int) -> c_int;
type FnRecvFrom =
    unsafe extern "system" fn(SOCKET, *mut u8, c_int, c_int, *mut SOCKADDR, *mut c_int) -> c_int;
type FnWsaSendTo = unsafe extern "system" fn(
    SOCKET,
    *const WSABUF,
    u32,
    *mut u32,
    u32,
    *const SOCKADDR,
    c_int,
    *mut OVERLAPPED,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> c_int;
type FnWsaRecvFrom = unsafe extern "system" fn(
    SOCKET,
    *const WSABUF,
    u32,
    *mut u32,
    *mut u32,
    *mut SOCKADDR,
    *mut c_int,
    *mut OVERLAPPED,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> c_int;

static PREFER_VIRTUAL_LAN: AtomicBool = AtomicBool::new(false);
static LOG_UDP_TELEMETRY: AtomicBool = AtomicBool::new(false);
static PREFERRED_CIDRS: OnceLock<Vec<Ipv4Cidr>> = OnceLock::new();
static START_TIME: OnceLock<Instant> = OnceLock::new();
static TELEMETRY: OnceLock<Mutex<UdpTelemetry>> = OnceLock::new();

static ORIG_GET_ADAPTERS_INFO: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static ORIG_BIND: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static ORIG_SENDTO: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static ORIG_RECVFROM: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static ORIG_WSA_SENDTO: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static ORIG_WSA_RECVFROM: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

pub fn install(host_base: *mut u8, image: &[u8], config: &Config) {
    PREFER_VIRTUAL_LAN.store(config.prefer_virtual_lan, Ordering::Relaxed);
    LOG_UDP_TELEMETRY.store(config.log_udp_telemetry, Ordering::Relaxed);
    let _ = PREFERRED_CIDRS.set(config.preferred_cidrs.clone());
    let _ = START_TIME.set(Instant::now());
    let _ = TELEMETRY.set(Mutex::new(UdpTelemetry::default()));

    if config.apply_cvar_overrides || config.prefer_virtual_lan || config.log_udp_telemetry {
        install_one(
            host_base,
            image,
            "IPHLPAPI.DLL",
            "GetAdaptersInfo",
            (detour_get_adapters_info as *const ()).cast::<c_void>(),
            &ORIG_GET_ADAPTERS_INFO,
        );
    }

    if config.apply_cvar_overrides || config.log_udp_telemetry {
        install_one(
            host_base,
            image,
            "WS2_32.dll",
            "bind",
            (detour_bind as *const ()).cast::<c_void>(),
            &ORIG_BIND,
        );
    }

    if config.log_udp_telemetry {
        install_one(
            host_base,
            image,
            "WS2_32.dll",
            "sendto",
            (detour_sendto as *const ()).cast::<c_void>(),
            &ORIG_SENDTO,
        );
        install_one(
            host_base,
            image,
            "WS2_32.dll",
            "recvfrom",
            (detour_recvfrom as *const ()).cast::<c_void>(),
            &ORIG_RECVFROM,
        );
        install_one(
            host_base,
            image,
            "WS2_32.dll",
            "WSASendTo",
            (detour_wsa_sendto as *const ()).cast::<c_void>(),
            &ORIG_WSA_SENDTO,
        );
        install_one(
            host_base,
            image,
            "WS2_32.dll",
            "WSARecvFrom",
            (detour_wsa_recvfrom as *const ()).cast::<c_void>(),
            &ORIG_WSA_RECVFROM,
        );
    }
}

fn install_one(
    host_base: *mut u8,
    image: &[u8],
    dll: &str,
    name: &str,
    detour: *const c_void,
    slot: &AtomicPtr<c_void>,
) {
    if unsafe { install_iat_hook(host_base, image, dll, name, detour, slot) } {
        log_line(&format!("iat.installed: {dll}!{name}"));
    } else {
        log_line(&format!("iat.skipped: {dll}!{name} (not imported)"));
    }
}

unsafe extern "system" fn detour_get_adapters_info(
    adapter_info: *mut IP_ADAPTER_INFO,
    size_ptr: *mut u32,
) -> u32 {
    ensure_cvar_overrides("GetAdaptersInfo");
    let orig_ptr = ORIG_GET_ADAPTERS_INFO.load(Ordering::Acquire);
    if orig_ptr.is_null() {
        return 1;
    }
    let orig: FnGetAdaptersInfo = unsafe { std::mem::transmute(orig_ptr) };
    let ret = unsafe { orig(adapter_info, size_ptr) };
    if ret != 0 || adapter_info.is_null() {
        return ret;
    }

    let preferred = PREFERRED_CIDRS.get().map_or(&[][..], Vec::as_slice);
    let mut ptrs: Vec<*mut IP_ADAPTER_INFO> = Vec::new();
    let mut cur = adapter_info;
    while !cur.is_null() && ptrs.len() < MAX_ADAPTERS {
        ptrs.push(cur);
        cur = unsafe { (*cur).Next };
    }
    let tail_next = cur;

    let mut ranked: Vec<(u8, usize, String, String, IP_ADAPTER_INFO)> =
        Vec::with_capacity(ptrs.len());
    for (idx, &ptr) in ptrs.iter().enumerate() {
        let info = unsafe { ptr.read() };
        let ip = fixed_cstr(&info.IpAddressList.IpAddress.String);
        let desc = fixed_cstr(&info.Description);
        let rank = rank_adapter(&ip, &desc, preferred);
        log_line(&format!(
            "adapter.seen: idx={idx} rank={rank} ip={ip} desc={desc:?}"
        ));
        ranked.push((rank, idx, ip, desc, info));
    }

    if PREFER_VIRTUAL_LAN.load(Ordering::Relaxed) && ranked.len() > 1 {
        ranked.sort_by_key(|(rank, orig_idx, _, _, _)| (*rank, *orig_idx));
        let changed = ranked.iter().enumerate().any(|(i, r)| r.1 != i);
        if changed {
            // Write sorted values back into the original caller-owned node slots and preserve tail.
            for (i, &dst_ptr) in ptrs.iter().enumerate() {
                let mut val = ranked[i].4;
                val.Next = if i + 1 < ptrs.len() {
                    ptrs[i + 1]
                } else {
                    tail_next
                };
                unsafe {
                    dst_ptr.write(val);
                }
            }
            log_line(&format!(
                "adapter.reordered: slot0 ip={} desc={:?} rank={}",
                ranked[0].2, ranked[0].3, ranked[0].0
            ));
        }
    }

    ret
}

unsafe extern "system" fn detour_bind(s: SOCKET, name: *const SOCKADDR, namelen: c_int) -> c_int {
    ensure_cvar_overrides("bind");
    let orig_ptr = ORIG_BIND.load(Ordering::Acquire);
    if orig_ptr.is_null() {
        return -1;
    }
    let orig: FnBind = unsafe { std::mem::transmute(orig_ptr) };
    let ret = unsafe { orig(s, name, namelen) };
    if ret == 0
        && LOG_UDP_TELEMETRY.load(Ordering::Relaxed)
        && let Some(addr) = unsafe { sockaddr_ipv4(name, namelen) }
        && let Some(lock) = TELEMETRY.get()
        && let Ok(mut telemetry) = lock.lock()
        && let Some(ev) = telemetry.record_bind(addr)
    {
        log_line(&ev.to_string());
    }
    ret
}

unsafe extern "system" fn detour_sendto(
    s: SOCKET,
    buf: *const u8,
    len: c_int,
    flags: c_int,
    to: *const SOCKADDR,
    tolen: c_int,
) -> c_int {
    let orig_ptr = ORIG_SENDTO.load(Ordering::Acquire);
    if orig_ptr.is_null() {
        return -1;
    }
    let orig: FnSendTo = unsafe { std::mem::transmute(orig_ptr) };
    let ret = unsafe { orig(s, buf, len, flags, to, tolen) };
    if ret > 0
        && let Some(peer) = unsafe { sockaddr_ipv4(to, tolen) }
        && let Ok(bytes) = usize::try_from(ret)
    {
        let sample = unsafe { slice_head(buf, bytes) };
        record_udp(peer, bytes, sample, true);
    }
    ret
}

unsafe extern "system" fn detour_recvfrom(
    s: SOCKET,
    buf: *mut u8,
    len: c_int,
    flags: c_int,
    from: *mut SOCKADDR,
    fromlen: *mut c_int,
) -> c_int {
    let orig_ptr = ORIG_RECVFROM.load(Ordering::Acquire);
    if orig_ptr.is_null() {
        return -1;
    }
    let orig: FnRecvFrom = unsafe { std::mem::transmute(orig_ptr) };
    let ret = unsafe { orig(s, buf, len, flags, from, fromlen) };
    if ret > 0
        && !fromlen.is_null()
        && let Some(peer) = unsafe { sockaddr_ipv4(from.cast_const(), *fromlen) }
        && let Ok(bytes) = usize::try_from(ret)
    {
        let sample = unsafe { slice_head(buf.cast_const(), bytes) };
        record_udp(peer, bytes, sample, false);
    }
    ret
}

#[allow(clippy::too_many_arguments)]
unsafe extern "system" fn detour_wsa_sendto(
    s: SOCKET,
    buffers: *const WSABUF,
    buffer_count: u32,
    bytes_sent: *mut u32,
    flags: u32,
    to: *const SOCKADDR,
    tolen: c_int,
    overlapped: *mut OVERLAPPED,
    completion: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> c_int {
    let orig_ptr = ORIG_WSA_SENDTO.load(Ordering::Acquire);
    if orig_ptr.is_null() {
        return -1;
    }
    // Capture send metadata and sample before forwarding so overlapped IOCP completion
    // cannot race with or free caller-owned WSABUF memory before we inspect it.
    let peer = unsafe { sockaddr_ipv4(to, tolen) };
    let planned_len = unsafe { sum_wsabuf_len(buffers, buffer_count) };
    let mut pre_sample = [0u8; 32];
    let pre_sample_len = unsafe {
        let head = first_wsabuf_head(buffers, buffer_count, planned_len);
        pre_sample[..head.len()].copy_from_slice(head);
        head.len()
    };

    let orig: FnWsaSendTo = unsafe { std::mem::transmute(orig_ptr) };
    let ret = unsafe {
        orig(
            s,
            buffers,
            buffer_count,
            bytes_sent,
            flags,
            to,
            tolen,
            overlapped,
            completion,
        )
    };
    if ret == 0
        && let Some(peer) = peer
    {
        let is_overlapped = !overlapped.is_null() || completion.is_some();
        let sent = if is_overlapped || bytes_sent.is_null() {
            planned_len
        } else {
            unsafe { *bytes_sent as usize }
        };
        if sent > 0 {
            let sample_len = pre_sample_len.min(sent);
            record_udp(peer, sent, &pre_sample[..sample_len], true);
        }
    }
    ret
}

#[allow(clippy::too_many_arguments)]
unsafe extern "system" fn detour_wsa_recvfrom(
    s: SOCKET,
    buffers: *const WSABUF,
    buffer_count: u32,
    bytes_recvd: *mut u32,
    flags: *mut u32,
    from: *mut SOCKADDR,
    fromlen: *mut c_int,
    overlapped: *mut OVERLAPPED,
    completion: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> c_int {
    let orig_ptr = ORIG_WSA_RECVFROM.load(Ordering::Acquire);
    if orig_ptr.is_null() {
        return -1;
    }
    let orig: FnWsaRecvFrom = unsafe { std::mem::transmute(orig_ptr) };
    let ret = unsafe {
        orig(
            s,
            buffers,
            buffer_count,
            bytes_recvd,
            flags,
            from,
            fromlen,
            overlapped,
            completion,
        )
    };
    let is_overlapped = !overlapped.is_null() || completion.is_some();
    if ret == 0
        && !is_overlapped
        && !bytes_recvd.is_null()
        && !fromlen.is_null()
        && let Some(peer) = unsafe { sockaddr_ipv4(from.cast_const(), *fromlen) }
    {
        let recvd = unsafe { *bytes_recvd as usize };
        if recvd > 0 {
            let sample = unsafe { first_wsabuf_head(buffers, buffer_count, recvd) };
            record_udp(peer, recvd, sample, false);
        }
    }
    ret
}

fn record_udp(peer: SocketAddrV4, bytes: usize, sample: &[u8], is_tx: bool) {
    let now_ms = START_TIME.get().map_or(0, |start| {
        u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
    });
    let events = {
        let Some(lock) = TELEMETRY.get() else {
            return;
        };
        let Ok(mut telemetry) = lock.lock() else {
            return;
        };
        if is_tx {
            telemetry.record_send(peer, bytes, sample, now_ms)
        } else {
            telemetry.record_recv(peer, bytes, sample, now_ms)
        }
    };
    for ev in events {
        log_line(&ev.to_string());
    }
}

unsafe fn slice_head<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        return &[];
    }
    unsafe { std::slice::from_raw_parts(ptr, len.min(32)) }
}

unsafe fn first_wsabuf_head<'a>(buffers: *const WSABUF, count: u32, max_bytes: usize) -> &'a [u8] {
    if buffers.is_null() || count == 0 || max_bytes == 0 {
        return &[];
    }
    let first = unsafe { &*buffers };
    unsafe { slice_head(first.buf, (first.len as usize).min(max_bytes)) }
}

unsafe fn sockaddr_ipv4(addr: *const SOCKADDR, len: c_int) -> Option<SocketAddrV4> {
    if addr.is_null() || len < c_int::try_from(std::mem::size_of::<SOCKADDR_IN>()).ok()? {
        return None;
    }
    let sa = unsafe { &*addr };
    if sa.sa_family != AF_INET {
        return None;
    }
    #[allow(clippy::cast_ptr_alignment)]
    let sin = unsafe { addr.cast::<SOCKADDR_IN>().read_unaligned() };
    let ip_bits = unsafe { sin.sin_addr.S_un.S_addr };
    let ip = Ipv4Addr::from(ip_bits.to_ne_bytes());
    let port = u16::from_be(sin.sin_port);
    Some(SocketAddrV4::new(ip, port))
}

unsafe fn sum_wsabuf_len(buffers: *const WSABUF, count: u32) -> usize {
    if buffers.is_null() || count == 0 || count > 64 {
        return 0;
    }
    let slice = unsafe { std::slice::from_raw_parts(buffers, count as usize) };
    slice.iter().map(|b| b.len as usize).sum()
}

fn fixed_cstr(buf: &[i8]) -> String {
    let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let bytes: Vec<u8> = buf[..nul].iter().map(|&b| b.cast_unsigned()).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}
