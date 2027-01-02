use std::cell::RefCell;
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::rc::Rc;

use netrunner_core::config::{Config, ConfigError, CvarValue, MAX_CONFIG_BYTES};
use netrunner_core::logging::{
    BoundedLogger, DEFAULT_MAX_LOG_BYTES, LOG_FLUSH_INTERVAL_MS, MAX_LOG_LINE_BYTES,
    MAX_MAX_LOG_BYTES, MIN_MAX_LOG_BYTES,
};
use netrunner_core::network::{Ipv4Cidr, TelemetryEvent, UdpTelemetry, rank_adapter};
use netrunner_core::pe::{PeLayout, find_import_iat_slots, parse_rtti_type_name};
use netrunner_core::redstone::{CvarKind, UNPACK_PROBES, all_probe_anchors, should_mirror_log};
use netrunner_core::scanner::{
    decode_cvar_init_site, decode_log_v_from_wrapper, find_binary_logger_gate,
    find_next_call_target, probe_anchors, shannon_entropy, validate_log_b_prologue,
    validate_return_false_target,
};

fn build_synthetic_pe(text: &[u8], rdata: &[u8]) -> Vec<u8> {
    let text_rva: u32 = 0x1000;
    let rdata_rva: u32 = 0x2000;
    let image_size: u32 = 0x4000;
    let mut image = vec![0u8; image_size as usize];

    // DOS header
    image[0..2].copy_from_slice(&0x5A4Du16.to_le_bytes());
    let pe_off: usize = 0x80;
    image[0x3C..0x40].copy_from_slice(&u32::try_from(pe_off).unwrap().to_le_bytes());

    // PE signature + COFF header (AMD64, 2 sections, 0xF0 optional header size)
    image[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    let coff = pe_off + 4;
    image[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    image[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes());
    image[coff + 16..coff + 18].copy_from_slice(&0x00F0u16.to_le_bytes());

    // Optional header (PE32+)
    let opt = coff + 20;
    image[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
    image[opt + 16..opt + 20].copy_from_slice(&text_rva.to_le_bytes());
    image[opt + 56..opt + 60].copy_from_slice(&image_size.to_le_bytes());

    // Section table (.text and .rdata)
    let sec = opt + 0xF0;
    write_section_header(
        &mut image[sec..sec + 40],
        *b".text\0\0\0",
        u32::try_from(text.len()).unwrap(),
        text_rva,
        0x6000_0020,
    );
    write_section_header(
        &mut image[sec + 40..sec + 80],
        *b".rdata\0\0",
        u32::try_from(rdata.len()).unwrap(),
        rdata_rva,
        0x4000_0040,
    );

    image[text_rva as usize..text_rva as usize + text.len()].copy_from_slice(text);
    image[rdata_rva as usize..rdata_rva as usize + rdata.len()].copy_from_slice(rdata);
    image
}

fn write_section_header(dst: &mut [u8], name: [u8; 8], vsize: u32, rva: u32, chars: u32) {
    dst[0..8].copy_from_slice(&name);
    dst[8..12].copy_from_slice(&vsize.to_le_bytes());
    dst[12..16].copy_from_slice(&rva.to_le_bytes());
    dst[16..20].copy_from_slice(&vsize.to_le_bytes());
    dst[20..24].copy_from_slice(&rva.to_le_bytes());
    dst[36..40].copy_from_slice(&chars.to_le_bytes());
}

fn encode_rip_lea_rcx(inst_rva: u32, target_rva: u32) -> [u8; 7] {
    let next_rip = inst_rva + 7;
    let disp = i32::try_from(i64::from(target_rva) - i64::from(next_rip)).unwrap();
    let d = disp.to_le_bytes();
    [0x48, 0x8D, 0x0D, d[0], d[1], d[2], d[3]]
}

#[test]
fn config_merges_overrides_and_rejects_untrusted_inputs() {
    let example = include_str!("../../../netrunner.example.toml");
    let parsed_example = Config::parse(example).expect("netrunner.example.toml must parse cleanly");
    assert_eq!(parsed_example, Config::default());

    let defaults = Config::default();
    assert!(defaults.enabled);
    assert_eq!(defaults.log_file, "netrunner.log");
    assert_eq!(
        defaults.cvars.get("RedstoneGlobals.PacketPayloadSize"),
        Some(&CvarValue::Int(1_100))
    );
    assert_eq!(
        defaults.cvars.get("RedstoneGlobals.DesiredPacketRate"),
        Some(&CvarValue::Int(60))
    );
    assert_eq!(
        defaults
            .cvars
            .get("RedstoneChannelManager.CongestionPingMs"),
        Some(&CvarValue::Int(800))
    );
    assert_eq!(
        defaults
            .cvars
            .get("RedstoneChannelManager.CongestionPacketRate"),
        Some(&CvarValue::Int(30))
    );
    assert_eq!(
        defaults
            .cvars
            .get("RedstoneDeliveryConnection.PacketSkippedOutoforderThreshold"),
        Some(&CvarValue::Int(20))
    );
    assert_eq!(
        defaults
            .cvars
            .get("RedstoneErrorLogging.ErrorChannelInactivityTime"),
        Some(&CvarValue::Int(350))
    );

    let custom = Config::parse(
        r#"
        log_file = "session.log"
        max_log_bytes = 1024
        unpack_timeout_ms = 500000
        [cvars]
        "RedstoneGlobals.PacketPayloadSize" = 1024
        "RedstoneGlobals.StunServerUri" = "stun:example.invalid:3478"
        "#,
    )
    .expect("valid custom config");

    assert_eq!(custom.log_file, "session.log");
    assert_eq!(custom.max_log_bytes, MIN_MAX_LOG_BYTES);
    assert_eq!(custom.unpack_timeout_ms, 60_000);

    let huge_cap = Config::parse("max_log_bytes = 999999999").expect("clamps upper bound");
    assert_eq!(huge_cap.max_log_bytes, MAX_MAX_LOG_BYTES);
    let disabled_log = Config::parse("max_log_bytes = 0").expect("allows zero to disable");
    assert_eq!(disabled_log.max_log_bytes, 0);
    assert_eq!(defaults.max_log_bytes, DEFAULT_MAX_LOG_BYTES);
    assert_eq!(
        custom.cvars.get("RedstoneGlobals.PacketPayloadSize"),
        Some(&CvarValue::Int(1024))
    );
    assert_eq!(
        custom.cvars.get("RedstoneGlobals.EnableIceKeepAlives"),
        Some(&CvarValue::Bool(true))
    );

    assert!(matches!(
        Config::parse(r#"log_file = "../escape.log""#),
        Err(ConfigError::InvalidLogFile(_))
    ));
    assert!(matches!(
        Config::parse("[cvars]\n\"Evil.Var\" = 1\n"),
        Err(ConfigError::InvalidCvarName(_))
    ));
    assert!(matches!(
        Config::parse("unknown_key = true\n"),
        Err(ConfigError::Parse(_))
    ));
    let oversized = vec![b' '; MAX_CONFIG_BYTES + 1];
    assert!(matches!(
        Config::from_bytes(&oversized),
        Err(ConfigError::TooLarge { .. })
    ));
}

#[test]
fn pe_parser_and_scanner_detect_unpacked_redstone_surfaces() {
    let mut rdata = Vec::new();
    rdata.extend_from_slice(b"\0");
    let debug_off = u32::try_from(rdata.len()).unwrap();
    rdata.extend_from_slice(b"RedstoneGlobals.DebugDisableTimeout\0");
    let payload_off = u32::try_from(rdata.len()).unwrap();
    rdata.extend_from_slice(b"RedstoneGlobals.PacketPayloadSize\0");
    let legacy_off = u32::try_from(rdata.len()).unwrap();
    rdata.extend_from_slice(b"MR2/LegacyLog\0");

    // Simulate encrypted .text first: high entropy, no valid LEA xrefs.
    let encrypted_text: Vec<u8> = (0..1024u32)
        .map(|i| u8::try_from((i.wrapping_mul(167) ^ (i >> 3)) & 0xFF).unwrap())
        .collect();
    assert!(shannon_entropy(&encrypted_text) > 7.5);

    let packed_image = build_synthetic_pe(&encrypted_text, &rdata);
    let packed_layout = PeLayout::parse(&packed_image).expect("parse packed PE");
    let packed_text = packed_layout.section(".text").unwrap();
    let packed_rdata = packed_layout.section(".rdata").unwrap();

    let before_unpack = probe_anchors(
        packed_text.mapped_bytes(&packed_image).unwrap(),
        packed_text.virtual_address,
        packed_rdata.mapped_bytes(&packed_image).unwrap(),
        packed_rdata.virtual_address,
        UNPACK_PROBES,
    );
    assert!(before_unpack.iter().all(|p| p.xrefs.is_empty()));

    // Now simulate unpacked .text with RIP-relative LEA instructions targeting .rdata strings.
    let text_rva = 0x1000u32;
    let rdata_rva = 0x2000u32;
    let mut unpacked_text = vec![0x90u8; 256];
    let lea_debug = encode_rip_lea_rcx(text_rva + 0x10, rdata_rva + debug_off);
    let lea_payload = encode_rip_lea_rcx(text_rva + 0x40, rdata_rva + payload_off);
    let lea_legacy = encode_rip_lea_rcx(text_rva + 0x70, rdata_rva + legacy_off);
    unpacked_text[0x10..0x17].copy_from_slice(&lea_debug);
    unpacked_text[0x40..0x47].copy_from_slice(&lea_payload);
    unpacked_text[0x70..0x77].copy_from_slice(&lea_legacy);
    assert!(shannon_entropy(&unpacked_text) < 2.0);

    let unpacked_image = build_synthetic_pe(&unpacked_text, &rdata);
    let layout = PeLayout::parse(&unpacked_image).expect("parse unpacked PE");
    let text_sec = layout.section(".text").unwrap();
    let rdata_sec = layout.section(".rdata").unwrap();

    let anchors = all_probe_anchors();
    let results = probe_anchors(
        text_sec.mapped_bytes(&unpacked_image).unwrap(),
        text_sec.virtual_address,
        rdata_sec.mapped_bytes(&unpacked_image).unwrap(),
        rdata_sec.virtual_address,
        &anchors,
    );

    let find_anchor = |name: &str| results.iter().find(|p| p.anchor == name).unwrap();
    assert_eq!(
        find_anchor("RedstoneGlobals.DebugDisableTimeout").xrefs[0].instruction_rva,
        text_rva + 0x10
    );
    assert_eq!(
        find_anchor("RedstoneGlobals.PacketPayloadSize").xrefs[0].instruction_rva,
        text_rva + 0x40
    );
    assert_eq!(
        find_anchor("MR2/LegacyLog").xrefs[0].instruction_rva,
        text_rva + 0x70
    );
}

#[test]
fn decoders_resolve_saber_cvar_rtti_and_logger_wrapper() {
    let text_rva = 0x1000u32;
    let rdata_rva = 0x2000u32;
    let image_base = 0x1_4000_0000u64;

    // 1. Build a synthetic CVar static initializer at text+0x20 pointing to cvar_obj at 0x2800.
    let mut text = vec![0x90u8; 0x200];
    let inst_rva = text_rva + 0x20;
    let str_disp = i32::try_from(i64::from(rdata_rva) - i64::from(inst_rva + 7)).unwrap();
    let cvar_obj_rva = 0x2800u32;
    let cvar_disp = i32::try_from(i64::from(cvar_obj_rva) - i64::from(inst_rva + 33)).unwrap();
    let mut init = Vec::new();
    init.extend_from_slice(&[0x48, 0x8D, 0x05]);
    init.extend_from_slice(&str_disp.to_le_bytes());
    init.extend_from_slice(&[
        0x45, 0x33, 0xC0, 0x66, 0x0F, 0x7F, 0x44, 0x24, 0x30, 0x48, 0x8D, 0x54, 0x24, 0x20, 0x48,
        0x89, 0x44, 0x24, 0x20, 0x48, 0x8D, 0x0D,
    ]);
    init.extend_from_slice(&cvar_disp.to_le_bytes());
    init.extend_from_slice(&[0xC7, 0x44, 0x24, 0x28, 0xFF]);
    text[0x20..0x20 + init.len()].copy_from_slice(&init);

    let decoded_cvar =
        decode_cvar_init_site(&text, text_rva, inst_rva).expect("decode cvar init site");
    assert_eq!(decoded_cvar.cvar_object_rva, cvar_obj_rva);

    // 2. Build a synthetic log_printf wrapper at text+0x80 calling log_v at text+0xC0.
    let wrapper_rva = text_rva + 0x80;
    let log_v_rva = text_rva + 0xC0;
    let rel_to_log_v = i32::try_from(i64::from(log_v_rva) - i64::from(wrapper_rva + 39)).unwrap();
    let mut wrapper = vec![
        0x48, 0x83, 0xEC, 0x48, 0x48, 0x8D, 0x44, 0x24, 0x78, 0x48, 0x89, 0x44, 0x24, 0x30, 0x48,
        0x8D, 0x44, 0x24, 0x30, 0x48, 0x89, 0x44, 0x24, 0x28, 0x48, 0x8B, 0x44, 0x24, 0x70, 0x48,
        0x89, 0x44, 0x24, 0x20, 0xE8,
    ];
    wrapper.extend_from_slice(&rel_to_log_v.to_le_bytes());
    text[0x80..0x80 + wrapper.len()].copy_from_slice(&wrapper);
    text[0xC0..0xD0].copy_from_slice(&[
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18,
        0x57,
    ]);

    // Emit a call to wrapper at text+0x60 and resolve end-to-end.
    let call_site_rva = text_rva + 0x60;
    let rel_to_wrapper =
        i32::try_from(i64::from(wrapper_rva) - i64::from(call_site_rva + 5)).unwrap();
    text[0x60] = 0xE8;
    text[0x61..0x65].copy_from_slice(&rel_to_wrapper.to_le_bytes());
    assert_eq!(
        find_next_call_target(&text, text_rva, call_site_rva, 16),
        Some((call_site_rva, wrapper_rva))
    );
    assert_eq!(
        find_next_call_target(&[0xE8, 0, 0, 0], text_rva, text_rva, 16),
        None
    );
    assert_eq!(
        decode_log_v_from_wrapper(&text, text_rva, wrapper_rva),
        Some((log_v_rva, 16))
    );

    // 2b. Validate release log_b prologue at text+0x100.
    let binary_logger_rva = text_rva + 0x100;
    text[0x100..0x10F].copy_from_slice(&[
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x18, 0x57, 0x48, 0x83, 0xEC, 0x20,
    ]);
    assert_eq!(
        validate_log_b_prologue(&text, text_rva, binary_logger_rva),
        Some((binary_logger_rva, 15))
    );

    // 3. Build synthetic MSVC x64 RTTI in .rdata and classify it.
    let mut rdata = vec![0u8; 0x200];
    let td_rva = rdata_rva + 0x100;
    rdata[0x110..0x110 + 26].copy_from_slice(b".?AV?$apCFG_VAR_IMPL@H$04@\0"[..26].as_ref());
    let col_rva = rdata_rva + 0x40;
    rdata[0x40..0x44].copy_from_slice(&1u32.to_le_bytes());
    rdata[0x4C..0x50].copy_from_slice(&td_rva.to_le_bytes());
    let vtable_rva = rdata_rva + 0x18;
    rdata[0x10..0x18].copy_from_slice(&(image_base + u64::from(col_rva)).to_le_bytes());

    let image = build_synthetic_pe(&text, &rdata);
    let rtti = parse_rtti_type_name(&image, image_base, image_base + u64::from(vtable_rva))
        .expect("parse synthetic RTTI");
    assert_eq!(CvarKind::from_rtti_name(&rtti), Some(CvarKind::Int32));
    assert!(!should_mirror_log(1, "network/binlog/packet", false));
    assert!(!should_mirror_log(2, "redstone/transport/socket", false));
    assert!(!should_mirror_log(2, "redstone/connection/debug", false));
    assert!(!should_mirror_log(2, "network/time_sync", false));
    assert!(!should_mirror_log(2, "network/replication", false));
    assert!(should_mirror_log(2, "network/mesh_host", false));
    assert!(should_mirror_log(2, "network/game_client", false));
    assert!(should_mirror_log(3, "redstone/qos", false));
    assert!(should_mirror_log(3, "hydra_mm/game_session", false));
    assert!(!should_mirror_log(3, "network/binlog/custom", false));
    assert!(!should_mirror_log(3, "network/replication/spawn", false));
    assert!(!should_mirror_log(3, "network/stun/send", false));
    assert!(!should_mirror_log(3, "render/shadows", false));
    assert!(!should_mirror_log(4, "game/strings", false));
    assert!(!should_mirror_log(5, "render/texture", false));
    assert!(should_mirror_log(4, "redstone/channel_manager", false));
    assert!(should_mirror_log(5, "cross_save", false));
    assert!(should_mirror_log(4, "mr2/modio/steam", false));
    assert!(should_mirror_log(1, b"network/binlog/packet", true));
    assert!(should_mirror_log(4, b"game/strings", true));
}

#[test]
fn scanner_resolves_binary_logger_gate_across_multiple_log_sites() {
    let text_rva = 0x1000u32;
    let mut gate_text = vec![0x90u8; 0x300];
    let gate_rva = text_rva + 0x10;
    // `movzx eax, byte ptr [rip + 0x100]; ret` (8-byte short getter)
    gate_text[0x10..0x18].copy_from_slice(&[0x0F, 0xB6, 0x05, 0x00, 0x01, 0x00, 0x00, 0xC3]);
    assert!(validate_return_false_target(&gate_text, text_rva, gate_rva));
    // `mov al, byte ptr [rip + 0x1cc]; ret` has 0xCC in disp32 and must still validate.
    gate_text[0x30..0x37].copy_from_slice(&[0x8A, 0x05, 0xCC, 0x01, 0x00, 0x00, 0xC3]);
    assert!(validate_return_false_target(
        &gate_text,
        text_rva,
        text_rva + 0x30
    ));
    assert!(!validate_return_false_target(
        &gate_text,
        text_rva,
        text_rva + 0x20
    ));

    let fake_wrapper_rva = text_rva + 0x180;
    // Site 1 at text+0x50: `call gate; test al, al; jne +0x20; <lea at +0x59>; call wrapper`
    let first_gate_call = text_rva + 0x50;
    let first_gate_disp =
        i32::try_from(i64::from(gate_rva) - i64::from(first_gate_call + 5)).unwrap();
    gate_text[0x50] = 0xE8;
    gate_text[0x51..0x55].copy_from_slice(&first_gate_disp.to_le_bytes());
    gate_text[0x55..0x59].copy_from_slice(&[0x84, 0xC0, 0x75, 0x20]); // target = text+0x79
    let first_lea_rva = text_rva + 0x59;
    let first_wrap_call = text_rva + 0x6A;
    let first_wrap_disp =
        i32::try_from(i64::from(fake_wrapper_rva) - i64::from(first_wrap_call + 5)).unwrap();
    gate_text[0x6A] = 0xE8;
    gate_text[0x6B..0x6F].copy_from_slice(&first_wrap_disp.to_le_bytes());

    // Site 2 at text+0xC0: `call gate; je +0x14c; test al, al; jne +0x24; <lea at +0xCF>; call wrapper`
    let second_gate_call = text_rva + 0xC0;
    let second_gate_disp =
        i32::try_from(i64::from(gate_rva) - i64::from(second_gate_call + 5)).unwrap();
    gate_text[0xC0] = 0xE8;
    gate_text[0xC1..0xC5].copy_from_slice(&second_gate_disp.to_le_bytes());
    gate_text[0xC5..0xCB].copy_from_slice(&[0x0F, 0x84, 0x4C, 0x01, 0x00, 0x00]);
    gate_text[0xCB..0xCF].copy_from_slice(&[0x84, 0xC0, 0x75, 0x24]); // target = text+0xF3
    let second_lea_rva = text_rva + 0xCF;
    let second_wrap_call = text_rva + 0xE0;
    let second_wrap_disp =
        i32::try_from(i64::from(fake_wrapper_rva) - i64::from(second_wrap_call + 5)).unwrap();
    gate_text[0xE0] = 0xE8;
    gate_text[0xE1..0xE5].copy_from_slice(&second_wrap_disp.to_le_bytes());

    let resolved_gate = find_binary_logger_gate(
        &gate_text,
        text_rva,
        &[
            (first_lea_rva, first_wrap_call),
            (second_lea_rva, second_wrap_call),
        ],
        &[fake_wrapper_rva],
    );
    assert_eq!(resolved_gate, Some(gate_rva));
    // Single site (even if duplicated in input) must fail open (requires >= 2 distinct sites).
    assert_eq!(
        find_binary_logger_gate(
            &gate_text,
            text_rva,
            &[(first_lea_rva, first_wrap_call)],
            &[fake_wrapper_rva],
        ),
        None
    );
    assert_eq!(
        find_binary_logger_gate(
            &gate_text,
            text_rva,
            &[
                (first_lea_rva, first_wrap_call),
                (first_lea_rva, first_wrap_call),
            ],
            &[fake_wrapper_rva],
        ),
        None
    );

    // A branch located within the first 5 bytes of `.text` cannot have a non-overlapping
    // preceding `call rel32` and must be skipped cleanly.
    let mut tiny_text = vec![0x90u8; 0x60];
    tiny_text[0] = 0xE8;
    tiny_text[2..6].copy_from_slice(&[0x84, 0xC0, 0x75, 0x10]);
    assert_eq!(
        find_binary_logger_gate(
            &tiny_text,
            text_rva,
            &[
                (text_rva + 6, text_rva + 0x0C),
                (text_rva + 6, text_rva + 0x0C)
            ],
            &[],
        ),
        None
    );
}

#[test]
fn network_ranking_udp_telemetry_and_iat_parsing_work_end_to_end() {
    // 1. Virtual LAN / Tailnet adapter prioritization
    let custom_cidrs = vec![Ipv4Cidr::parse("10.77.0.0/16").expect("valid CIDR")];
    assert_eq!(rank_adapter("10.77.1.2", "Custom Mesh", &custom_cidrs), 0);
    assert_eq!(rank_adapter("100.88.1.4", "Tailscale Tunnel", &[]), 1);
    assert_eq!(rank_adapter("10.20.0.5", "WireGuard Tunnel", &[]), 2);
    assert_eq!(rank_adapter("192.168.1.20", "Intel Ethernet", &[]), 3);
    assert_eq!(rank_adapter("198.51.100.9", "Public WAN", &[]), 4);
    assert_eq!(rank_adapter("0.0.0.0", "Disconnected", &[]), 5);
    assert_eq!(rank_adapter("169.254.1.9", "APIPA", &[]), 5);

    assert!(matches!(
        Config::parse(r#"preferred_cidrs = ["not-a-cidr"]"#),
        Err(ConfigError::InvalidCidr(_))
    ));

    // 2. UDP telemetry tracks bind, peers, proxy MTU risk, rx silence gaps, and periodic summaries
    let mut telemetry = UdpTelemetry::default();
    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 48_880);
    assert_eq!(
        telemetry.record_bind(bind_addr),
        Some(TelemetryEvent::Bound { addr: bind_addr })
    );
    let peer = SocketAddrV4::new(Ipv4Addr::new(100, 64, 0, 2), 48_880);
    let ev1 = telemetry.record_send(peer, 1_100, &[0xAA, 0xBB], 100);
    assert!(ev1.contains(&TelemetryEvent::NewPeer {
        peer,
        direction: "tx"
    }));
    assert!(ev1.contains(&TelemetryEvent::NewMaxPayload {
        direction: "tx",
        bytes: 1_100,
        exceeds_proxy_mtu: false
    }));

    let ev2 = telemetry.record_recv(peer, 1_264, &[0xCC], 200);
    assert!(ev2.contains(&TelemetryEvent::NewMaxPayload {
        direction: "rx",
        bytes: 1_264,
        exceeds_proxy_mtu: true
    }));

    let ev3 = telemetry.record_send(peer, 64, &[0xDD], 5_500);
    assert!(
        ev3.iter()
            .any(|e| matches!(e, TelemetryEvent::PeerRxGap { gap_ms, .. } if *gap_ms >= 2_500))
    );
    assert!(
        !ev3.iter()
            .any(|e| matches!(e, TelemetryEvent::Summary { .. }))
    );

    let ev4 = telemetry.record_send(peer, 64, &[0xDD], 15_500);
    assert!(
        ev4.iter()
            .any(|e| matches!(e, TelemetryEvent::Summary { peers: 1, .. }))
    );

    // Storm detection triggers when a single peer receives >= 250 TX packets within 1 s
    let mut storm_seen = false;
    for i in 0..260u64 {
        let evs = telemetry.record_send(peer, 78, &[0x40, 0x00, 0x00, 0x4A], 10_000 + i);
        if evs.iter().any(|e| {
            matches!(
                e,
                TelemetryEvent::PacketStorm {
                    packet_bytes: 78,
                    ..
                }
            )
        }) {
            storm_seen = true;
        }
    }
    assert!(storm_seen, "expected packet storm detection above 250 pps");

    // Filling past MAX_TRACKED_PEERS evicts the least-recently-active peer instead of dropping new ones
    for i in 1..=40u8 {
        let p = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, i), 48_880);
        let evs = telemetry.record_send(p, 32, &[i], 20_000 + u64::from(i) * 10);
        assert!(evs.contains(&TelemetryEvent::NewPeer {
            peer: p,
            direction: "tx"
        }));
    }

    // 3. Synthetic PE32+ import directory parsing (named + ordinal IAT slots)
    let mut pe = build_synthetic_pe(&[0x90; 16], &[0; 16]);
    let imp_rva = 0x3000u32;
    // Set DataDirectory[1] (Import Table) RVA at pe_off(0x80) + 24 + 120 = 0x110
    pe[0x110..0x114].copy_from_slice(&imp_rva.to_le_bytes());
    pe[0x114..0x118].copy_from_slice(&40u32.to_le_bytes());

    let lookup_rva = 0x3080u32;
    let thunk_rva = 0x3100u32;
    let dll_name_rva = 0x3180u32;
    let fn_name_rva = 0x31A0u32;

    // Import descriptor 0
    pe[0x3000..0x3004].copy_from_slice(&lookup_rva.to_le_bytes());
    pe[0x300C..0x3010].copy_from_slice(&dll_name_rva.to_le_bytes());
    pe[0x3010..0x3014].copy_from_slice(&thunk_rva.to_le_bytes());
    pe[0x3180..0x318D].copy_from_slice(b"IPHLPAPI.DLL\0");
    pe[0x31A0..0x31A2].copy_from_slice(&64u16.to_le_bytes());
    pe[0x31A2..0x31B2].copy_from_slice(b"GetAdaptersInfo\0");
    // ILT entry 0: named import; ILT entry 1: ordinal import (#2)
    pe[0x3080..0x3088].copy_from_slice(&u64::from(fn_name_rva).to_le_bytes());
    pe[0x3088..0x3090].copy_from_slice(&((1u64 << 63) | 2).to_le_bytes());

    let slots = find_import_iat_slots(&pe, "iphlpapi.dll").expect("found import descriptor");
    assert_eq!(
        slots,
        vec![
            (Some("GetAdaptersInfo".to_owned()), thunk_rva),
            (None, thunk_rva + 8),
        ]
    );
}

#[derive(Clone, Default)]
struct CountingSink {
    buf: Rc<RefCell<Vec<u8>>>,
    write_calls: Rc<RefCell<usize>>,
}

impl Write for CountingSink {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        *self.write_calls.borrow_mut() += 1;
        self.buf.borrow_mut().extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn bounded_logger_batches_writes_deduplicates_and_enforces_size_cap() {
    // 1. Batches lines in memory instead of issuing per-line writes, deduplicates repeats,
    //    and flushes when the flush interval elapses.
    let sink = CountingSink::default();
    let mut logger = BoundedLogger::new(Some(sink.clone()), 4096);
    logger.write_line(100, "first event");
    logger.write_line(200, "repeated event");
    logger.write_line(300, "repeated event");
    logger.write_line(400, "repeated event");
    assert_eq!(
        *sink.write_calls.borrow(),
        0,
        "small writes within flush interval should stay buffered in memory"
    );

    logger.write_line(LOG_FLUSH_INTERVAL_MS + 100, "after interval");
    assert_eq!(
        *sink.write_calls.borrow(),
        1,
        "batched lines should flush in a single sequential write"
    );
    let output = String::from_utf8(sink.buf.borrow().clone()).unwrap();
    assert!(output.contains("first event"));
    assert!(output.contains("previous line repeated 2 times"));
    assert!(output.contains("after interval"));

    // 2. Truncates oversized single lines cleanly on UTF-8 boundaries.
    let sink_trunc = CountingSink::default();
    let mut trunc_logger = BoundedLogger::new(Some(sink_trunc.clone()), 4096);
    let huge = "a".repeat(MAX_LOG_LINE_BYTES + 500);
    trunc_logger.write_line(10, &huge);
    trunc_logger.flush(10);
    let trunc_out = String::from_utf8(sink_trunc.buf.borrow().clone()).unwrap();
    assert!(trunc_out.len() < MAX_LOG_LINE_BYTES + 32);

    // 3. Hard byte cap writes one final suppression notice and performs zero further writes.
    let sink_cap = CountingSink::default();
    let mut capped = BoundedLogger::new(Some(sink_cap.clone()), 120);
    for i in 0..50u64 {
        capped.write_line(i * 100, &format!("line number {i} with payload text"));
    }
    assert!(capped.is_capped());
    let writes_at_cap = *sink_cap.write_calls.borrow();
    let len_at_cap = sink_cap.buf.borrow().len();
    for i in 50..200u64 {
        capped.write_line(i * 1000, &format!("post cap line {i}"));
    }
    capped.flush(300_000);
    assert_eq!(*sink_cap.write_calls.borrow(), writes_at_cap);
    assert_eq!(sink_cap.buf.borrow().len(), len_at_cap);
    let cap_out = String::from_utf8(sink_cap.buf.borrow().clone()).unwrap();
    assert!(cap_out.contains("log size limit (120 bytes) reached; suppressing further writes"));

    // 4. max_bytes == 0 performs zero writes.
    let sink_off = CountingSink::default();
    let mut disabled = BoundedLogger::new(Some(sink_off.clone()), 0);
    disabled.write_line(10, "ignored");
    disabled.flush(20);
    assert_eq!(*sink_off.write_calls.borrow(), 0);
    assert!(sink_off.buf.borrow().is_empty());
}
