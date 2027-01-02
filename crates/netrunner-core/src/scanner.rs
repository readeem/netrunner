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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CvarInitSite {
    pub instruction_rva: u32,
    pub cvar_object_rva: u32,
}

/// Decodes a standard Redstone static cvar initializer starting at `inst_rva` inside `.text`.
/// Matches `lea rax, [rip+name]; xor r8d, r8d; movdqa [rsp+0x30], xmm0; lea rdx, [rsp+0x20];
/// mov [rsp+0x20], rax; lea rcx, [rip+cvar_obj]`.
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
    let window = text.get(off..off + 33)?;
    if window[0] != 0x48 || window[1] != 0x8D || window[2] != 0x05 {
        return None;
    }
    if &window[7..29] != EXPECTED_MID {
        return None;
    }
    let cvar_disp = i32::from_le_bytes([window[29], window[30], window[31], window[32]]);
    let cvar_next_rip = inst_rva.wrapping_add(33);
    let cvar_object_rva = cvar_next_rip.wrapping_add_signed(cvar_disp);

    Some(CvarInitSite {
        instruction_rva: inst_rva,
        cvar_object_rva,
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
    if text.len() < 5 {
        return None;
    }
    let off = usize::try_from(start_rva.checked_sub(text_rva)?).ok()?;
    let limit = text.len() - 5;
    if off > limit {
        return None;
    }
    let end = off.saturating_add(max_scan).min(limit);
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

/// Locates Saber's `is_binary_logger_enabled()` gate across multiple resolved `log_printf` sites.
///
/// Each `(inst_rva, call_log_printf_rva)` pair identifies a `LOG(...)` macro's `log_printf` branch.
/// Immediately before that branch, Saber emits `call is_binary_logger_enabled`, optionally a
/// non-clobbering guard check, and `test al, al; jne <binary_branch>` jumping past `call log_printf`.
/// Requires consensus across at least 2 distinct callsites and a recognized function start at the
/// target RVA so a 3-byte `xor eax, eax; ret` patch can be applied safely without overflowing short
/// getters.
#[must_use]
pub fn find_binary_logger_gate(
    text: &[u8],
    text_rva: u32,
    log_printf_sites: &[(u32, u32)],
    excluded_targets: &[u32],
) -> Option<u32> {
    if log_printf_sites.len() < 2 || text.len() < 16 {
        return None;
    }

    let text_end = text_rva.wrapping_add(u32::try_from(text.len()).ok()?);
    let mut seen_branches: Vec<u32> = Vec::new();
    let mut votes: HashMap<u32, (usize, usize)> = HashMap::new();

    for &(inst_rva, call_rva) in log_printf_sites {
        let Some(branch_rva) = find_branch_over_log_printf(text, text_rva, inst_rva, call_rva)
        else {
            continue;
        };
        if seen_branches.contains(&branch_rva) {
            continue;
        }
        seen_branches.push(branch_rva);
        let Some(branch_off) = branch_rva
            .checked_sub(text_rva)
            .and_then(|d| usize::try_from(d).ok())
        else {
            continue;
        };
        let Some(scan_end) = branch_off.checked_sub(5) else {
            continue;
        };
        let scan_start = branch_off.saturating_sub(32);
        let mut seen_at_site = Vec::new();
        for pos in (scan_start..=scan_end).rev() {
            if text[pos] != 0xE8 {
                continue;
            }
            let rel =
                i32::from_le_bytes([text[pos + 1], text[pos + 2], text[pos + 3], text[pos + 4]]);
            let Ok(pos_u32) = u32::try_from(pos) else {
                continue;
            };
            let site_rva = text_rva.wrapping_add(pos_u32);
            let target = site_rva.wrapping_add(5).wrapping_add_signed(rel);
            if target < text_rva
                || target >= text_end
                || excluded_targets.contains(&target)
                || seen_at_site.contains(&target)
                || !validate_return_false_target(text, text_rva, target)
            {
                continue;
            }
            seen_at_site.push(target);
            let is_adjacent = usize::from(pos + 5 == branch_off);
            let entry = votes.entry(target).or_insert((0, 0));
            entry.0 += 1;
            entry.1 += is_adjacent;
        }
    }

    votes
        .into_iter()
        .filter(|&(_, (sites, _))| sites >= 2)
        .max_by_key(|&(target, (sites, adjacent))| (sites, adjacent, std::cmp::Reverse(target)))
        .map(|(target, _)| target)
}

/// Validates that `fn_rva` begins with a recognized x64 function start that can be safely
/// patched with 3 bytes (`31 C0 C3`: `xor eax, eax; ret`).
#[must_use]
pub fn validate_return_false_target(text: &[u8], text_rva: u32, fn_rva: u32) -> bool {
    let Some(off) = fn_rva
        .checked_sub(text_rva)
        .and_then(|d| usize::try_from(d).ok())
    else {
        return false;
    };
    let Some(b) = text.get(off..) else {
        return false;
    };
    // Recognized getters and MSVC x64 prologues whose first instruction is >= 3 bytes
    // (or `mov al, 1; ret` where byte 2 is already `ret`, or `push reg; sub rsp, imm8`).
    (b.len() >= 6 && (b.starts_with(&[0x8A, 0x05]) || b.starts_with(&[0x8B, 0x05])))
        || (b.len() >= 7
            && (b.starts_with(&[0x0F, 0xB6, 0x05])
                || b.starts_with(&[0x80, 0x3D])
                || b.starts_with(&[0x83, 0x3D])
                || b.starts_with(&[0x48, 0x8B, 0x05])
                || b.starts_with(&[0x48, 0x81, 0xEC])))
        || (b.len() >= 8 && b.starts_with(&[0x48, 0x83, 0x3D]))
        || (b.len() >= 4 && b.starts_with(&[0x48, 0x83, 0xEC]))
        || (b.len() >= 5
            && (b.starts_with(&[0x48, 0x89, 0x5C, 0x24])
                || b.starts_with(&[0x48, 0x89, 0x4C, 0x24])))
        || b.starts_with(&[0xB0, 0x01, 0xC3])
        || (b.len() >= 6 && b[0] == 0xB8 && b[5] == 0xC3)
        || (b.len() >= 5
            && matches!(b[0], 0x53 | 0x55 | 0x56 | 0x57)
            && b[1..4] == [0x48, 0x83, 0xEC])
        || (b.len() >= 6
            && b[0] == 0x40
            && matches!(b[1], 0x53 | 0x55 | 0x56 | 0x57)
            && b[2..5] == [0x48, 0x83, 0xEC])
}

fn find_branch_over_log_printf(
    text: &[u8],
    text_rva: u32,
    inst_rva: u32,
    call_rva: u32,
) -> Option<u32> {
    let inst_off = usize::try_from(inst_rva.checked_sub(text_rva)?).ok()?;
    let min_target = call_rva.wrapping_add(5);
    let max_target = call_rva.wrapping_add(160);
    let scan_start = inst_off.saturating_sub(128);

    for pos in (scan_start..inst_off).rev() {
        let Some(slice) = text.get(pos..inst_off) else {
            continue;
        };
        let target = if slice.len() >= 4 && slice[0] == 0x84 && slice[1] == 0xC0 && slice[2] == 0x75
        {
            let disp = i32::from(slice[3].cast_signed());
            let next_rip = text_rva.wrapping_add(u32::try_from(pos + 4).ok()?);
            next_rip.wrapping_add_signed(disp)
        } else if slice.len() >= 8
            && slice[0] == 0x84
            && slice[1] == 0xC0
            && slice[2] == 0x0F
            && slice[3] == 0x85
        {
            let disp = i32::from_le_bytes([slice[4], slice[5], slice[6], slice[7]]);
            let next_rip = text_rva.wrapping_add(u32::try_from(pos + 8).ok()?);
            next_rip.wrapping_add_signed(disp)
        } else {
            continue;
        };

        if target > min_target && target <= max_target {
            return Some(text_rva.wrapping_add(u32::try_from(pos).ok()?));
        }
    }
    None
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
