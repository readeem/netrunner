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

    // 4. Exercise IPHLPAPI!GetAdaptersInfo and WS2_32 UDP calls through the installed IAT hooks.
    exercise_adapters_info();
    exercise_udp_loopback();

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
        AF_INET, IN_ADDR, IN_ADDR_0, INVALID_SOCKET, IPPROTO_UDP, SOCK_DGRAM, SOCKADDR,
        SOCKADDR_IN, WSACleanup, WSADATA, WSAStartup, bind, closesocket, recvfrom, sendto, socket,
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
