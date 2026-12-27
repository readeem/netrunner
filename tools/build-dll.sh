#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

cargo zigbuild --release --target x86_64-pc-windows-gnu -p netrunner-dll

mkdir -p dist
cp target/x86_64-pc-windows-gnu/release/version.dll dist/version.dll

python3 - <<'EOF'
import struct, sys

data = open("dist/version.dll", "rb").read()
assert data[:2] == b"MZ", "dist/version.dll is not a PE image"
e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
assert data[e_lfanew:e_lfanew+4] == b"PE\x00\x00", "missing PE signature"
_, machine, num_sec, _, _, _, opt_size, _ = struct.unpack_from("<IHHIIIHH", data, e_lfanew)
assert machine == 0x8664, f"expected x86-64 PE, got 0x{machine:x}"

opt_off = e_lfanew + 24
exp_rva, _ = struct.unpack_from("<II", data, opt_off + 112)
imp_rva, _ = struct.unpack_from("<II", data, opt_off + 112 + 8)
sec_off = opt_off + opt_size
sections = []
for i in range(num_sec):
    s = data[sec_off + i*40 : sec_off + (i+1)*40]
    vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", s, 8)
    sections.append((vaddr, vsize, rptr, rsize))

def rva_to_off(rva):
    for va, vsz, rp, rs in sections:
        if va <= rva < va + max(vsz, rs):
            return rp + (rva - va)
    return None

# Verify all 17 VERSION.dll exports exist
exp_off = rva_to_off(exp_rva)
assert exp_off is not None, "missing export table"
num_names = struct.unpack_from("<I", data, exp_off + 24)[0]
names_rva = struct.unpack_from("<I", data, exp_off + 32)[0]
names_off = rva_to_off(names_rva)
exports = set()
for i in range(num_names):
    nrva = struct.unpack_from("<I", data, names_off + i*4)[0]
    noff = rva_to_off(nrva)
    exports.add(data[noff:data.index(b"\x00", noff)].decode("ascii"))

expected = {
    "GetFileVersionInfoA",
    "GetFileVersionInfoByHandle",
    "GetFileVersionInfoExA",
    "GetFileVersionInfoExW",
    "GetFileVersionInfoSizeA",
    "GetFileVersionInfoSizeExA",
    "GetFileVersionInfoSizeExW",
    "GetFileVersionInfoSizeW",
    "GetFileVersionInfoW",
    "VerFindFileA",
    "VerFindFileW",
    "VerInstallFileA",
    "VerInstallFileW",
    "VerLanguageNameA",
    "VerLanguageNameW",
    "VerQueryValueA",
    "VerQueryValueW",
}
missing = expected - exports
extra = exports - expected
assert not missing, f"missing VERSION.dll exports: {sorted(missing)}"
assert not extra, f"unexpected extra exports in version.dll: {sorted(extra)}"

# Verify only standard Windows system DLLs are imported (no MinGW/GCC runtime DLLs).
allowed_imports = {
    "kernel32.dll",
    "ntdll.dll",
    "msvcrt.dll",
    "bcryptprimitives.dll",
}
imports = set()
if imp_rva:
    off = rva_to_off(imp_rva)
    while True:
        _, _, _, name_rva, _ = struct.unpack_from("<IIIII", data, off)
        if name_rva == 0:
            break
        noff = rva_to_off(name_rva)
        dll = data[noff:data.index(b"\x00", noff)].decode("ascii").lower()
        imports.add(dll)
        off += 20

unexpected = {
    d
    for d in imports
    if d not in allowed_imports
    and not d.startswith("api-ms-win-crt-")
    and not d.startswith("api-ms-win-core-")
}
assert not unexpected, f"unexpected runtime DLL imports: {sorted(unexpected)}"
print(f"Verified dist/version.dll ({len(data)} bytes): {len(exports)} exact exports, imports={sorted(imports)}")
EOF
