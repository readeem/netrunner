use netrunner_core::config::{Config, ConfigError, CvarValue, MAX_CONFIG_BYTES};
use netrunner_core::pe::PeLayout;
use netrunner_core::redstone::{UNPACK_PROBES, all_probe_anchors};
use netrunner_core::scanner::{find_pattern, parse_pattern, probe_anchors, shannon_entropy};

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
    let defaults = Config::default();
    assert!(defaults.enabled);
    assert_eq!(defaults.log_file, "netrunner.log");
    assert_eq!(
        defaults.cvars.get("RedstoneGlobals.PacketPayloadSize"),
        Some(&CvarValue::Int(1_100))
    );

    let custom = Config::parse(
        r#"
        log_file = "session.log"
        unpack_timeout_ms = 500000
        [cvars]
        "RedstoneGlobals.PacketPayloadSize" = 1024
        "RedstoneGlobals.StunServerUri" = "stun:example.invalid:3478"
        "#,
    )
    .expect("valid custom config");

    assert_eq!(custom.log_file, "session.log");
    assert_eq!(custom.unpack_timeout_ms, 60_000);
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

    let pattern = parse_pattern("48 8D 0D ?? ?? ?? ?? 90").expect("valid pattern");
    let pattern_hits = find_pattern(&unpacked_text, &pattern);
    assert_eq!(pattern_hits, vec![0x10, 0x40, 0x70]);
}
