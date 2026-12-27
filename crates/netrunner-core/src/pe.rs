use std::fmt;

const DOS_MAGIC: u16 = 0x5A4D;
const PE_SIGNATURE: u32 = 0x0000_4550;
const PE32_PLUS_MAGIC: u16 = 0x020B;
const MACHINE_AMD64: u16 = 0x8664;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeLayout {
    pub image_size: u32,
    pub entry_point_rva: u32,
    pub sections: Vec<Section>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeError {
    Truncated,
    InvalidDosHeader,
    InvalidPeSignature,
    UnsupportedArchitecture(u16),
    UnsupportedOptionalHeader(u16),
}

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "PE header is truncated"),
            Self::InvalidDosHeader => write!(f, "missing MZ DOS header"),
            Self::InvalidPeSignature => write!(f, "missing PE signature"),
            Self::UnsupportedArchitecture(machine) => {
                write!(
                    f,
                    "unsupported PE machine 0x{machine:04x} (expected x86-64)"
                )
            }
            Self::UnsupportedOptionalHeader(magic) => {
                write!(
                    f,
                    "unsupported optional header magic 0x{magic:04x} (expected PE32+)"
                )
            }
        }
    }
}

impl std::error::Error for PeError {}

impl PeLayout {
    /// Parses PE32+ x86-64 headers from either an on-disk PE file or a memory-mapped module image.
    ///
    /// # Errors
    /// Returns [`PeError`] if headers are truncated, malformed, or not x86-64 PE32+.
    pub fn parse(bytes: &[u8]) -> Result<Self, PeError> {
        if read_u16(bytes, 0)? != DOS_MAGIC {
            return Err(PeError::InvalidDosHeader);
        }
        let pe_off = usize::try_from(read_u32(bytes, 0x3C)?).map_err(|_| PeError::Truncated)?;
        if read_u32(bytes, pe_off)? != PE_SIGNATURE {
            return Err(PeError::InvalidPeSignature);
        }

        let coff_off = pe_off.checked_add(4).ok_or(PeError::Truncated)?;
        let machine = read_u16(bytes, coff_off)?;
        if machine != MACHINE_AMD64 {
            return Err(PeError::UnsupportedArchitecture(machine));
        }
        let section_count = usize::from(read_u16(bytes, coff_off + 2)?);
        let optional_size = usize::from(read_u16(bytes, coff_off + 16)?);

        let opt_off = coff_off.checked_add(20).ok_or(PeError::Truncated)?;
        let magic = read_u16(bytes, opt_off)?;
        if magic != PE32_PLUS_MAGIC {
            return Err(PeError::UnsupportedOptionalHeader(magic));
        }
        let entry_point_rva = read_u32(bytes, opt_off + 16)?;
        let image_size = read_u32(bytes, opt_off + 56)?;

        let sec_table_off = opt_off
            .checked_add(optional_size)
            .ok_or(PeError::Truncated)?;
        let mut sections = Vec::with_capacity(section_count);
        for index in 0..section_count {
            let off = sec_table_off
                .checked_add(index * 40)
                .ok_or(PeError::Truncated)?;
            let name_bytes = bytes.get(off..off + 8).ok_or(PeError::Truncated)?;
            let name_len = name_bytes.iter().position(|&b| b == 0).unwrap_or(8);
            let name = String::from_utf8_lossy(&name_bytes[..name_len]).into_owned();
            sections.push(Section {
                name,
                virtual_size: read_u32(bytes, off + 8)?,
                virtual_address: read_u32(bytes, off + 12)?,
                raw_size: read_u32(bytes, off + 16)?,
                raw_offset: read_u32(bytes, off + 20)?,
                characteristics: read_u32(bytes, off + 36)?,
            });
        }

        Ok(Self {
            image_size,
            entry_point_rva,
            sections,
        })
    }

    #[must_use]
    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|sec| sec.name == name)
    }
}

impl Section {
    /// Returns the slice for this section from a memory-mapped module image.
    #[must_use]
    pub fn mapped_bytes<'a>(&self, image: &'a [u8]) -> Option<&'a [u8]> {
        let start = usize::try_from(self.virtual_address).ok()?;
        let len = usize::try_from(self.virtual_size.max(self.raw_size)).ok()?;
        let end = start.checked_add(len)?.min(image.len());
        image.get(start..end)
    }

    /// Returns the slice for this section from an unmapped on-disk PE file.
    #[must_use]
    pub fn raw_bytes<'a>(&self, file: &'a [u8]) -> Option<&'a [u8]> {
        let start = usize::try_from(self.raw_offset).ok()?;
        let len = usize::try_from(self.raw_size).ok()?;
        let end = start.checked_add(len)?;
        file.get(start..end)
    }
}

/// Locates the IAT thunk table RVA range (`first_thunk_rva`, slot count) for an imported DLL
/// inside a memory-mapped PE32+ image. Matching DLL names is case-insensitive.
#[must_use]
pub fn find_import_iat_slots(image: &[u8], dll_name: &str) -> Option<Vec<(Option<String>, u32)>> {
    if read_u16(image, 0).ok()? != DOS_MAGIC {
        return None;
    }
    let pe_off = usize::try_from(read_u32(image, 0x3C).ok()?).ok()?;
    if read_u32(image, pe_off).ok()? != PE_SIGNATURE {
        return None;
    }
    let opt_off = pe_off.checked_add(24)?;
    if read_u16(image, opt_off).ok()? != PE32_PLUS_MAGIC {
        return None;
    }
    // Import directory entry is DataDirectory[1] at opt_off + 112 + 8.
    let import_rva = usize::try_from(read_u32(image, opt_off.checked_add(120)?).ok()?).ok()?;
    if import_rva == 0 {
        return None;
    }

    let mut desc_off = import_rva;
    loop {
        let orig_first_thunk = read_u32(image, desc_off).ok()?;
        let name_rva = read_u32(image, desc_off.checked_add(12)?).ok()?;
        let first_thunk = read_u32(image, desc_off.checked_add(16)?).ok()?;
        if orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            return None;
        }
        let dll = read_cstr(image, usize::try_from(name_rva).ok()?)?;
        if dll.eq_ignore_ascii_case(dll_name) {
            let mut slots = Vec::new();
            let lookup_base = if orig_first_thunk != 0 {
                orig_first_thunk
            } else {
                first_thunk
            };
            let mut idx: u32 = 0;
            loop {
                let lookup_rva = lookup_base.checked_add(idx.checked_mul(8)?)?;
                let thunk_rva = first_thunk.checked_add(idx.checked_mul(8)?)?;
                let entry = read_u64(image, usize::try_from(lookup_rva).ok()?)?;
                if entry == 0 {
                    break;
                }
                let name = if (entry & (1u64 << 63)) != 0 || orig_first_thunk == 0 {
                    None
                } else {
                    let hint_name_off = usize::try_from(entry & 0x7FFF_FFFF).ok()?;
                    read_cstr(image, hint_name_off.checked_add(2)?)
                };
                slots.push((name, thunk_rva));
                idx = idx.checked_add(1)?;
            }
            return Some(slots);
        }
        desc_off = desc_off.checked_add(20)?;
    }
}

fn read_cstr(bytes: &[u8], offset: usize) -> Option<String> {
    let tail = bytes.get(offset..offset.saturating_add(256).min(bytes.len()))?;
    let nul = tail.iter().position(|&b| b == 0)?;
    String::from_utf8(tail[..nul].to_vec()).ok()
}

/// Resolves an MSVC x64 `RTTICompleteObjectLocator` type descriptor name from a vtable address.
#[must_use]
pub fn parse_rtti_type_name(image: &[u8], image_base: u64, vtable_va: u64) -> Option<String> {
    let vtable_offset = usize::try_from(vtable_va.checked_sub(image_base)?).ok()?;
    let locator_slot = vtable_offset.checked_sub(8)?;
    let locator_va = read_u64(image, locator_slot)?;
    let locator_offset = usize::try_from(locator_va.checked_sub(image_base)?).ok()?;
    // x64 RTTICompleteObjectLocator: sig=1 (+0), pTypeDescriptor RVA (+12)
    let sig = read_u32(image, locator_offset).ok()?;
    if sig != 1 {
        return None;
    }
    let td_rva = usize::try_from(read_u32(image, locator_offset.checked_add(12)?).ok()?).ok()?;
    let name_start = td_rva.checked_add(16)?;
    let tail = image.get(name_start..name_start.saturating_add(128).min(image.len()))?;
    let nul = tail.iter().position(|&b| b == 0)?;
    if nul == 0 {
        return None;
    }
    String::from_utf8(tail[..nul].to_vec()).ok()
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, PeError> {
    let slice = bytes.get(offset..offset + 2).ok_or(PeError::Truncated)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, PeError> {
    let slice = bytes.get(offset..offset + 4).ok_or(PeError::Truncated)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}
