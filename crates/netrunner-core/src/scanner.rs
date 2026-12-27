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
