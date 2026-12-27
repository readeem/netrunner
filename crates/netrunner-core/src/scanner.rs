use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XrefSite {
    pub instruction_rva: u32,
    pub target_rva: u32,
    pub context_before: Vec<u8>,
    pub context_after: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorProbe {
    pub anchor: String,
    pub string_rvas: Vec<u32>,
    pub xrefs: Vec<XrefSite>,
}

/// Finds all RVAs of an ASCII needle inside a section (such as `.rdata`).
/// When `exact_cstr` is true, matches only when terminated by NUL and preceded by NUL or section start.
#[must_use]
pub fn find_ascii_rvas(
    section: &[u8],
    section_rva: u32,
    needle: &str,
    exact_cstr: bool,
) -> Vec<u32> {
    let needle_bytes = needle.as_bytes();
    if needle_bytes.is_empty() || needle_bytes.len() > section.len() {
        return Vec::new();
    }

    let mut matches = Vec::new();
    let mut pos = 0;
    while pos + needle_bytes.len() <= section.len() {
        let Some(rel) = find_subslice(&section[pos..], needle_bytes) else {
            break;
        };
        let idx = pos + rel;
        let end = idx + needle_bytes.len();
        let boundary_ok = if exact_cstr {
            let start_ok = idx == 0 || section[idx - 1] == 0;
            let end_ok = section.get(end).copied() == Some(0);
            start_ok && end_ok
        } else {
            true
        };
        if boundary_ok && let Ok(offset) = u32::try_from(idx) {
            matches.push(section_rva.wrapping_add(offset));
        }
        pos = idx + 1;
    }
    matches
}

/// Scans `.text` in a single pass for x86-64 RIP-relative `LEA r64, [rip + disp32]`
/// instructions pointing at any RVA in `targets`.
#[must_use]
pub fn find_rip_lea_xrefs(
    text: &[u8],
    text_rva: u32,
    targets: &[u32],
    context_before_len: usize,
    context_after_len: usize,
) -> Vec<XrefSite> {
    if text.len() < 7 || targets.is_empty() {
        return Vec::new();
    }

    let mut sorted_targets = targets.to_vec();
    sorted_targets.sort_unstable();
    sorted_targets.dedup();

    let mut sites = Vec::new();
    let last = text.len() - 7;
    for i in 0..=last {
        let rex = text[i];
        if (rex != 0x48 && rex != 0x4C) || text[i + 1] != 0x8D {
            continue;
        }
        let modrm = text[i + 2];
        // ModRM mod=00, rm=101 encodes RIP-relative disp32 on x86-64.
        if (modrm & 0xC7) != 0x05 {
            continue;
        }
        let disp = i32::from_le_bytes([text[i + 3], text[i + 4], text[i + 5], text[i + 6]]);
        let Ok(inst_off) = u32::try_from(i) else {
            break;
        };
        let inst_rva = text_rva.wrapping_add(inst_off);
        let next_rip = inst_rva.wrapping_add(7);
        let target_rva = next_rip.wrapping_add_signed(disp);
        if sorted_targets.binary_search(&target_rva).is_ok() {
            let before_start = i.saturating_sub(context_before_len);
            let after_end = (i + 7 + context_after_len).min(text.len());
            sites.push(XrefSite {
                instruction_rva: inst_rva,
                target_rva,
                context_before: text[before_start..i].to_vec(),
                context_after: text[i..after_end].to_vec(),
            });
        }
    }
    sites
}

/// Probes a batch of `.rdata` string anchors and resolves all `.text` RIP-relative `LEA` xrefs
/// in a single scan over `.text`.
#[must_use]
pub fn probe_anchors(
    text: &[u8],
    text_rva: u32,
    rdata: &[u8],
    rdata_rva: u32,
    anchors: &[(&str, bool)],
) -> Vec<AnchorProbe> {
    let mut results = Vec::with_capacity(anchors.len());
    let mut target_to_indices: HashMap<u32, Vec<usize>> = HashMap::new();
    let mut all_targets = Vec::new();

    for (idx, &(anchor, exact_cstr)) in anchors.iter().enumerate() {
        let rvas = find_ascii_rvas(rdata, rdata_rva, anchor, exact_cstr);
        for &rva in &rvas {
            target_to_indices.entry(rva).or_default().push(idx);
            all_targets.push(rva);
        }
        results.push(AnchorProbe {
            anchor: anchor.to_owned(),
            string_rvas: rvas,
            xrefs: Vec::new(),
        });
    }

    let xrefs = find_rip_lea_xrefs(text, text_rva, &all_targets, 8, 24);
    for site in xrefs {
        if let Some(indices) = target_to_indices.get(&site.target_rva) {
            for &idx in indices {
                results[idx].xrefs.push(site.clone());
            }
        }
    }

    results
}

/// Parses an IDA-style hex pattern such as `"48 8D 0D ?? ?? ?? ?? E8"`.
#[must_use]
pub fn parse_pattern(pattern: &str) -> Option<Vec<Option<u8>>> {
    let mut out = Vec::new();
    for token in pattern.split_whitespace() {
        if token == "?" || token == "??" {
            out.push(None);
        } else if token.len() == 2 {
            out.push(Some(u8::from_str_radix(token, 16).ok()?));
        } else {
            return None;
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

/// Finds all byte offsets matching a masked pattern.
#[must_use]
pub fn find_pattern(haystack: &[u8], pattern: &[Option<u8>]) -> Vec<usize> {
    if pattern.is_empty() || pattern.len() > haystack.len() {
        return Vec::new();
    }
    let mut matches = Vec::new();
    let limit = haystack.len() - pattern.len();
    'outer: for i in 0..=limit {
        for (offset, expected) in pattern.iter().enumerate() {
            if let Some(byte) = expected
                && haystack[i + offset] != *byte
            {
                continue 'outer;
            }
        }
        matches.push(i);
    }
    matches
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CvarInitSite {
    pub instruction_rva: u32,
    pub cvar_object_rva: u32,
    pub ctor_rva: Option<u32>,
}

/// Decodes a standard Redstone static cvar initializer starting at `inst_rva` inside `.text`.
/// Matches `lea rax, [rip+name]; xor r8d, r8d; movdqa [rsp+0x30], xmm0; lea rdx, [rsp+0x20];
/// mov [rsp+0x20], rax; lea rcx, [rip+cvar_obj]; [call ctor]`.
#[must_use]
pub fn decode_cvar_init_site(text: &[u8], text_rva: u32, inst_rva: u32) -> Option<CvarInitSite> {
    const EXPECTED_MID: &[u8] = &[
        0x45, 0x33, 0xC0, // xor r8d, r8d
        0x66, 0x0F, 0x7F, 0x44, 0x24, 0x30, // movdqa [rsp+0x30], xmm0
        0x48, 0x8D, 0x54, 0x24, 0x20, // lea rdx, [rsp+0x20]
        0x48, 0x89, 0x44, 0x24, 0x20, // mov [rsp+0x20], rax
        0x48, 0x8D, 0x0D, // lea rcx, [rip + disp32]
    ];

    let off = usize::try_from(inst_rva.checked_sub(text_rva)?).ok()?;
    let window = text.get(off..off + 38)?;
    if window[0] != 0x48 || window[1] != 0x8D || window[2] != 0x05 {
        return None;
    }
    if &window[7..29] != EXPECTED_MID {
        return None;
    }
    let cvar_disp = i32::from_le_bytes([window[29], window[30], window[31], window[32]]);
    let cvar_next_rip = inst_rva.wrapping_add(33);
    let cvar_object_rva = cvar_next_rip.wrapping_add_signed(cvar_disp);

    let ctor_rva = if window[33] == 0xE8 {
        let rel = i32::from_le_bytes([window[34], window[35], window[36], window[37]]);
        Some(inst_rva.wrapping_add(38).wrapping_add_signed(rel))
    } else {
        None
    };

    Some(CvarInitSite {
        instruction_rva: inst_rva,
        cvar_object_rva,
        ctor_rva,
    })
}

/// Finds the first near relative `call rel32` (`E8`) within `max_scan` bytes starting at `start_rva`.
#[must_use]
pub fn find_next_call_target(
    text: &[u8],
    text_rva: u32,
    start_rva: u32,
    max_scan: usize,
) -> Option<(u32, u32)> {
    let off = usize::try_from(start_rva.checked_sub(text_rva)?).ok()?;
    let end = (off + max_scan).min(text.len().saturating_sub(5));
    for i in off..=end {
        if text[i] == 0xE8 {
            let rel = i32::from_le_bytes([text[i + 1], text[i + 2], text[i + 3], text[i + 4]]);
            let call_rva = text_rva.wrapping_add(u32::try_from(i).ok()?);
            let target_rva = call_rva.wrapping_add(5).wrapping_add_signed(rel);
            return Some((call_rva, target_rva));
        }
    }
    None
}

/// Decodes the inner `log_v` function from a `log_printf` varargs wrapper and validates its
/// non-RIP-relative 16-byte prologue for safe inline hooking.
#[must_use]
pub fn decode_log_v_from_wrapper(
    text: &[u8],
    text_rva: u32,
    wrapper_rva: u32,
) -> Option<(u32, usize)> {
    const WRAPPER_PREFIX: &[u8] = &[
        0x48, 0x83, 0xEC, 0x48, // sub rsp, 0x48
        0x48, 0x8D, 0x44, 0x24, 0x78, // lea rax, [rsp+0x78]
        0x48, 0x89, 0x44, 0x24, 0x30, // mov [rsp+0x30], rax
        0x48, 0x8D, 0x44, 0x24, 0x30, // lea rax, [rsp+0x30]
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp+0x28], rax
        0x48, 0x8B, 0x44, 0x24, 0x70, // mov rax, [rsp+0x70]
        0x48, 0x89, 0x44, 0x24, 0x20, // mov [rsp+0x20], rax
        0xE8, // call log_v
    ];
    const LOG_V_PROLOGUE: &[u8] = &[
        0x48, 0x89, 0x5C, 0x24, 0x08, // mov [rsp+0x08], rbx
        0x48, 0x89, 0x6C, 0x24, 0x10, // mov [rsp+0x10], rbp
        0x48, 0x89, 0x74, 0x24, 0x18, // mov [rsp+0x18], rsi
        0x57, // push rdi
    ];

    let off = usize::try_from(wrapper_rva.checked_sub(text_rva)?).ok()?;
    let wrapper = text.get(off..off + 39)?;
    if &wrapper[..35] != WRAPPER_PREFIX {
        return None;
    }
    let rel = i32::from_le_bytes([wrapper[35], wrapper[36], wrapper[37], wrapper[38]]);
    let log_v_rva = wrapper_rva.wrapping_add(39).wrapping_add_signed(rel);

    let log_v_off = usize::try_from(log_v_rva.checked_sub(text_rva)?).ok()?;
    let prologue = text.get(log_v_off..log_v_off + LOG_V_PROLOGUE.len())?;
    if prologue != LOG_V_PROLOGUE {
        return None;
    }
    Some((log_v_rva, LOG_V_PROLOGUE.len()))
}

/// Validates Saber's release binary logger (`log_b`) non-RIP-relative 15-byte prologue
/// (`mov [rsp+8], rbx; mov [rsp+0x18], rsi; push rdi; sub rsp, 0x20`).
#[must_use]
pub fn validate_log_b_prologue(text: &[u8], text_rva: u32, fn_rva: u32) -> Option<(u32, usize)> {
    const LOG_B_PROLOGUE: &[u8] = &[
        0x48, 0x89, 0x5C, 0x24, 0x08, // mov [rsp+0x08], rbx
        0x48, 0x89, 0x74, 0x24, 0x18, // mov [rsp+0x18], rsi
        0x57, // push rdi
        0x48, 0x83, 0xEC, 0x20, // sub rsp, 0x20
    ];

    let off = usize::try_from(fn_rva.checked_sub(text_rva)?).ok()?;
    let prologue = text.get(off..off + LOG_B_PROLOGUE.len())?;
    (prologue == LOG_B_PROLOGUE).then_some((fn_rva, LOG_B_PROLOGUE.len()))
}

/// Scans `.text` for RIP-relative `MOV` (`8B`/`89`/`0F B6`/`F3 0F 10`) or `LEA` (`8D`)
/// instructions referencing any RVA in `targets`.
#[must_use]
pub fn find_rip_data_refs(text: &[u8], text_rva: u32, targets: &[u32]) -> Vec<(u32, u32)> {
    if text.len() < 7 || targets.is_empty() {
        return Vec::new();
    }
    let mut sorted = targets.to_vec();
    sorted.sort_unstable();
    sorted.dedup();

    let mut hits = Vec::new();
    let limit = text.len() - 6;
    for i in 0..=limit {
        let b0 = text[i];
        // Match 6-byte RIP-relative (`8B/89/8D/3B/39/0F B6` with ModRM mod=00, rm=101)
        let (inst_len, disp_off) =
            if matches!(b0, 0x8B | 0x89 | 0x8D | 0x3B | 0x39) && (text[i + 1] & 0xC7) == 0x05 {
                (6usize, 2usize)
            } else if (b0 == 0x48 || b0 == 0x4C || b0 == 0x44)
                && i + 7 <= text.len()
                && matches!(text[i + 1], 0x8B | 0x89 | 0x8D | 0x3B | 0x39)
                && (text[i + 2] & 0xC7) == 0x05
            {
                (7usize, 3usize)
            } else {
                continue;
            };
        let disp = i32::from_le_bytes([
            text[i + disp_off],
            text[i + disp_off + 1],
            text[i + disp_off + 2],
            text[i + disp_off + 3],
        ]);
        let Ok(off_u32) = u32::try_from(i) else {
            break;
        };
        let inst_rva = text_rva.wrapping_add(off_u32);
        let target = inst_rva
            .wrapping_add(u32::try_from(inst_len).unwrap_or(6))
            .wrapping_add_signed(disp);
        if sorted.binary_search(&target).is_ok() {
            hits.push((inst_rva, target));
        }
    }
    hits
}

/// Computes Shannon entropy in bits/byte over a byte sample (encrypted `.text` is ~7.99; x64 code is ~6.0-6.7).
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn shannon_entropy(sample: &[u8]) -> f64 {
    if sample.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &byte in sample {
        counts[usize::from(byte)] += 1;
    }
    let total = sample.len() as f64;
    let mut entropy = 0.0;
    for count in counts {
        if count > 0 {
            let p = (count as f64) / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let first = *needle.first()?;
    let mut offset = 0;
    while offset + needle.len() <= haystack.len() {
        let rel = haystack[offset..].iter().position(|&b| b == first)?;
        let candidate = offset + rel;
        if candidate + needle.len() > haystack.len() {
            return None;
        }
        if &haystack[candidate..candidate + needle.len()] == needle {
            return Some(candidate);
        }
        offset = candidate + 1;
    }
    None
}
