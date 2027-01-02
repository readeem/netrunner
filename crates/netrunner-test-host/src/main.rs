#[cfg(not(windows))]
fn main() {
    eprintln!("netrunner-test-host is a Windows x64 test binary");
}

#[cfg(windows)]
fn main() {
    win_main();
}

#[cfg(windows)]
fn win_main() {
    use std::ffi::c_void;
    use std::path::PathBuf;

    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FIXEDFILEINFO, VerLanguageNameW,
        VerQueryValueW,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, GetCurrentProcessId, WaitForSingleObject,
    };

    // Emit genuine `.rdata` Redstone anchor strings and `.text` RIP-relative LEA references.
    let anchor_sum = reference_redstone_anchors();
    assert!(anchor_sum > 0, "anchor references must remain live");

    // 1. Verify forwarded VerLanguageNameW via our version.dll proxy.
    let mut lang_buf = [0u16; 128];
    let lang_len = unsafe {
        VerLanguageNameW(
            0x0409,
            lang_buf.as_mut_ptr(),
            u32::try_from(lang_buf.len()).unwrap(),
        )
    };
    assert!(lang_len > 0, "VerLanguageNameW returned 0");
    let lang = String::from_utf16_lossy(&lang_buf[..lang_len as usize]);
    assert!(
        lang.to_ascii_lowercase().contains("english"),
        "unexpected VerLanguageNameW output: {lang}"
    );

    // 2. Verify forwarded GetFileVersionInfoSizeW / GetFileVersionInfoW / VerQueryValueW.
    let target: Vec<u16> = "C:\\windows\\system32\\kernel32.dll\0"
        .encode_utf16()
        .collect();
    let mut handle = 0u32;
    let info_size = unsafe { GetFileVersionInfoSizeW(target.as_ptr(), &raw mut handle) };
    assert!(
        info_size > 0,
        "GetFileVersionInfoSizeW returned 0 for kernel32.dll"
    );

    let mut data = vec![0u8; info_size as usize];
    let ok = unsafe {
        GetFileVersionInfoW(
            target.as_ptr(),
            handle,
            info_size,
            data.as_mut_ptr().cast::<c_void>(),
        )
    };
    assert_ne!(ok, 0, "GetFileVersionInfoW failed");

    let sub_block: Vec<u16> = "\\\0".encode_utf16().collect();
    let mut val_ptr: *mut c_void = std::ptr::null_mut();
    let mut val_len = 0u32;
    let q_ok = unsafe {
        VerQueryValueW(
            data.as_ptr().cast::<c_void>(),
            sub_block.as_ptr(),
            &raw mut val_ptr,
            &raw mut val_len,
        )
    };
    assert_ne!(q_ok, 0, "VerQueryValueW failed");
    assert!(
        val_len as usize >= std::mem::size_of::<VS_FIXEDFILEINFO>() && !val_ptr.is_null(),
        "VerQueryValueW returned invalid VS_FIXEDFILEINFO"
    );
    let fixed = unsafe { &*val_ptr.cast::<VS_FIXEDFILEINFO>() };
    assert_eq!(
        fixed.dwSignature, 0xFEEF_04BD,
        "unexpected VS_FIXEDFILEINFO signature: 0x{:08x}",
        fixed.dwSignature
    );

    // 3. Synchronize deterministically with version.dll's Phase 1 worker completion event.
    let pid = unsafe { GetCurrentProcessId() };
    let mut ev_name: Vec<u16> = format!("Local\\NetrunnerPhase1Ready_{pid}\0")
        .encode_utf16()
        .collect();
    let ev = unsafe { CreateEventW(std::ptr::null(), 1, 0, ev_name.as_mut_ptr()) };
    assert!(!ev.is_null(), "CreateEventW failed");
    let wait = unsafe { WaitForSingleObject(ev, 10_000) };
    unsafe {
        CloseHandle(ev);
    }
    assert_eq!(
        wait, WAIT_OBJECT_0,
        "timed out waiting for version.dll Phase 1 initialization"
    );

    // 4. Exercise IPHLPAPI!GetAdaptersInfo, WS2_32 UDP hooks, and formatted log_v redirection.
    exercise_adapters_info();
    exercise_udp_loopback();
    exercise_synthetic_game_logger();

    // 5. Report the directory containing the exe/log for caller verification.
    let exe = std::env::current_exe().expect("current_exe");
    let dir = exe.parent().map(PathBuf::from).expect("exe parent");
    println!("NETRUNNER_TEST_HOST_OK dir={}", dir.display());
}

#[cfg(windows)]
fn exercise_adapters_info() {
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetAdaptersInfo, IP_ADAPTER_INFO};

    let mut size = 0u32;
    let first = unsafe { GetAdaptersInfo(std::ptr::null_mut(), &raw mut size) };
    assert!(
        first == ERROR_BUFFER_OVERFLOW || first == 0,
        "GetAdaptersInfo size query failed: {first}"
    );
    if size > 0 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let rc =
            unsafe { GetAdaptersInfo(buf.as_mut_ptr().cast::<IP_ADAPTER_INFO>(), &raw mut size) };
        assert_eq!(rc, 0, "GetAdaptersInfo call failed: {rc}");
    }
}

#[cfg(windows)]
fn exercise_udp_loopback() {
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, IN_ADDR, IN_ADDR_0, INVALID_SOCKET, IPPROTO_UDP, SO_RCVBUF, SOCK_DGRAM, SOCKADDR,
        SOCKADDR_IN, SOL_SOCKET, WSACleanup, WSADATA, WSAStartup, bind, closesocket, recvfrom,
        sendto, setsockopt, socket,
    };

    let mut wsa: WSADATA = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { WSAStartup(0x0202, &raw mut wsa) },
        0,
        "WSAStartup failed"
    );

    let rx = unsafe { socket(i32::from(AF_INET), SOCK_DGRAM, IPPROTO_UDP) };
    let tx = unsafe { socket(i32::from(AF_INET), SOCK_DGRAM, IPPROTO_UDP) };
    assert_ne!(rx, INVALID_SOCKET, "rx socket failed");
    assert_ne!(tx, INVALID_SOCKET, "tx socket failed");

    let rx_addr = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: 48_881u16.to_be(),
        sin_addr: IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from_ne_bytes([127, 0, 0, 1]),
            },
        },
        sin_zero: [0; 8],
    };
    let addr_len = i32::try_from(std::mem::size_of::<SOCKADDR_IN>()).unwrap();
    assert_eq!(
        unsafe { bind(rx, (&raw const rx_addr).cast::<SOCKADDR>(), addr_len) },
        0,
        "bind failed"
    );
    // Simulate SnowRunner shrinking SO_RCVBUF after bind; netrunner should clamp it upward.
    let small_buf = 65_536i32;
    assert_eq!(
        unsafe {
            setsockopt(
                rx,
                SOL_SOCKET,
                SO_RCVBUF,
                (&raw const small_buf).cast::<u8>(),
                4,
            )
        },
        0,
        "setsockopt SO_RCVBUF failed"
    );

    let payload = vec![0x5Au8; 1_100];
    let sent = unsafe {
        sendto(
            tx,
            payload.as_ptr(),
            i32::try_from(payload.len()).unwrap(),
            0,
            (&raw const rx_addr).cast::<SOCKADDR>(),
            addr_len,
        )
    };
    assert_eq!(sent, 1_100, "sendto failed");

    let mut recv_buf = vec![0u8; 2048];
    let mut from_addr: SOCKADDR_IN = unsafe { std::mem::zeroed() };
    let mut from_len = addr_len;
    let recvd = unsafe {
        recvfrom(
            rx,
            recv_buf.as_mut_ptr(),
            i32::try_from(recv_buf.len()).unwrap(),
            0,
            (&raw mut from_addr).cast::<SOCKADDR>(),
            &raw mut from_len,
        )
    };
    assert_eq!(recvd, 1_100, "recvfrom failed");

    unsafe {
        closesocket(tx);
        closesocket(rx);
        WSACleanup();
    }
}

#[cfg(windows)]
fn exercise_synthetic_game_logger() {
    use std::ffi::c_char;
    use std::sync::atomic::Ordering;

    // Emit multiple formatted logs across both synthetic Saber LOG(...) sites.
    // Because netrunner patches `fake_is_binary_logger_enabled` to return false, every call
    // must route through `fake_log_printf -> fake_log_v` with full `vsnprintf` formatting.
    unsafe {
        synthetic_log_disconnect(
            c"peer-1".as_ptr().cast::<c_char>(),
            c"CHANNEL_TIMEOUT".as_ptr().cast::<c_char>(),
        );
        synthetic_log_disconnect(
            c"peer-2".as_ptr().cast::<c_char>(),
            c"REMOTE_CHANNEL_TIMEOUT".as_ptr().cast::<c_char>(),
        );
        synthetic_log_natinfo(3, c"198.51.100.7:48881".as_ptr().cast::<c_char>());
        // Noisy per-packet L1/L2 logs and non-network L4 warnings must be filtered out.
        synthetic_log_noise(
            1,
            c"network/binlog/packet".as_ptr().cast::<c_char>(),
            c"packet_uid: %i".as_ptr().cast::<c_char>(),
            42,
        );
        synthetic_log_noise(
            2,
            c"redstone/transport/socket".as_ptr().cast::<c_char>(),
            c"sendto len %i".as_ptr().cast::<c_char>(),
            1100,
        );
        synthetic_log_noise(
            2,
            c"network/time_sync".as_ptr().cast::<c_char>(),
            c"Sync timestamps changed: %i".as_ptr().cast::<c_char>(),
            -17,
        );
        synthetic_log_noise(
            4,
            c"game/strings".as_ptr().cast::<c_char>(),
            c"Duplicate string id %i".as_ptr().cast::<c_char>(),
            99,
        );
    }

    let binlog_hits = SYNTHETIC_BINLOG_HITS.load(Ordering::Relaxed);
    let orig_log_v_hits = SYNTHETIC_ORIG_LOG_V_HITS.load(Ordering::Relaxed);
    println!("NETRUNNER_LOGGER_STATS binlog_hits={binlog_hits} orig_log_v_hits={orig_log_v_hits}");
}

#[cfg(windows)]
#[unsafe(no_mangle)]
static SYNTHETIC_BINLOG_ENABLED: u8 = 1;

#[cfg(windows)]
#[unsafe(no_mangle)]
static SYNTHETIC_BINLOG_HITS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(windows)]
#[unsafe(no_mangle)]
static SYNTHETIC_ORIG_LOG_V_HITS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

#[cfg(windows)]
unsafe extern "system" {
    fn synthetic_log_disconnect(peer: *const std::ffi::c_char, reason: *const std::ffi::c_char);
    fn synthetic_log_natinfo(nat_type: i32, mapped: *const std::ffi::c_char);
    fn synthetic_log_noise(
        level: u32,
        cat: *const std::ffi::c_char,
        fmt: *const std::ffi::c_char,
        val: i32,
    );
}

#[cfg(windows)]
std::arch::global_asm!(
    ".section .rdata,\"dr\"",
    "SYN_FMT_DISCONNECT: .asciz \"Session DisconnectPeer() called for peer %s, reason %s\"",
    "SYN_FMT_NATINFO:    .asciz \"NatInfo: type %d, mapped %s\"",
    "SYN_CAT_SESSION:    .asciz \"redstone/session\"",
    "SYN_CAT_STUN:       .asciz \"network/stun\"",
    "SYN_TAG_EMPTY:      .asciz \"\"",
    ".text",
    ".p2align 4",
    "fake_is_binary_logger_enabled:",
    "movzx eax, byte ptr [rip + SYNTHETIC_BINLOG_ENABLED]",
    "ret",
    ".p2align 4",
    "fake_log_v:",
    "mov qword ptr [rsp + 0x08], rbx",
    "mov qword ptr [rsp + 0x10], rbp",
    "mov qword ptr [rsp + 0x18], rsi",
    "push rdi",
    "lock inc qword ptr [rip + SYNTHETIC_ORIG_LOG_V_HITS]",
    "pop rdi",
    "mov rbx, qword ptr [rsp + 0x08]",
    "mov rbp, qword ptr [rsp + 0x10]",
    "mov rsi, qword ptr [rsp + 0x18]",
    "ret",
    ".p2align 4",
    "fake_log_printf:",
    "sub rsp, 0x48",
    "lea rax, [rsp + 0x78]",
    "mov qword ptr [rsp + 0x30], rax",
    "lea rax, [rsp + 0x30]",
    "mov qword ptr [rsp + 0x28], rax",
    "mov rax, qword ptr [rsp + 0x70]",
    "mov qword ptr [rsp + 0x20], rax",
    "call fake_log_v",
    "add rsp, 0x48",
    "ret",
    ".p2align 4",
    ".globl synthetic_log_disconnect",
    "synthetic_log_disconnect:",
    "sub rsp, 0x48",
    "mov qword ptr [rsp + 0x28], rcx",
    "mov qword ptr [rsp + 0x30], rdx",
    "call fake_is_binary_logger_enabled",
    "test al, al",
    "jne 2f",
    "lea rax, [rip + SYN_FMT_DISCONNECT]",
    "mov qword ptr [rsp + 0x20], rax",
    "lea r9, [rip + SYN_TAG_EMPTY]",
    "lea r8, [rip + SYN_CAT_SESSION]",
    "mov edx, 3",
    "xor ecx, ecx",
    "call fake_log_printf",
    "jmp 3f",
    "2:",
    "lock inc qword ptr [rip + SYNTHETIC_BINLOG_HITS]",
    "3:",
    "add rsp, 0x48",
    "ret",
    ".p2align 4",
    ".globl synthetic_log_natinfo",
    "synthetic_log_natinfo:",
    "sub rsp, 0x48",
    "mov dword ptr [rsp + 0x28], ecx",
    "mov qword ptr [rsp + 0x30], rdx",
    "call fake_is_binary_logger_enabled",
    "cmp qword ptr [rsp + 0x30], 0",
    "je 3f",
    "test al, al",
    "jne 2f",
    "lea rax, [rip + SYN_FMT_NATINFO]",
    "mov qword ptr [rsp + 0x20], rax",
    "lea r9, [rip + SYN_TAG_EMPTY]",
    "lea r8, [rip + SYN_CAT_STUN]",
    "mov edx, 3",
    "xor ecx, ecx",
    "call fake_log_printf",
    "jmp 3f",
    "2:",
    "lock inc qword ptr [rip + SYNTHETIC_BINLOG_HITS]",
    "3:",
    "add rsp, 0x48",
    "ret",
    ".p2align 4",
    ".globl synthetic_log_noise",
    "synthetic_log_noise:",
    "sub rsp, 0x48",
    "mov dword ptr [rsp + 0x28], r9d",
    "mov qword ptr [rsp + 0x20], r8",
    "mov r8, rdx",
    "mov edx, ecx",
    "lea r9, [rip + SYN_TAG_EMPTY]",
    "xor ecx, ecx",
    "call fake_log_printf",
    "add rsp, 0x48",
    "ret",
);

#[cfg(windows)]
#[inline(never)]
fn reference_redstone_anchors() -> usize {
    static ANCHOR_DEBUG: [u8; 37] = *b"\0RedstoneGlobals.DebugDisableTimeout\0";
    static ANCHOR_PAYLOAD: [u8; 35] = *b"\0RedstoneGlobals.PacketPayloadSize\0";
    static ANCHOR_LEGACY: [u8; 15] = *b"\0MR2/LegacyLog\0";

    let a = std::hint::black_box(&ANCHOR_DEBUG[1..]).as_ptr() as usize;
    let b = std::hint::black_box(&ANCHOR_PAYLOAD[1..]).as_ptr() as usize;
    let c = std::hint::black_box(&ANCHOR_LEGACY[1..]).as_ptr() as usize;
    a ^ b ^ c
}
