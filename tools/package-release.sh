#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

workspace_version="$(python3 - <<'EOF'
import tomllib
data = tomllib.load(open("Cargo.toml", "rb"))
print(data["workspace"]["package"]["version"])
EOF
)"

tag="${1:-v${workspace_version}}"
tag="v${tag#v}"

if [[ "${tag#v}" != "$workspace_version" ]]; then
  echo "error: release tag '$tag' does not match Cargo.toml workspace version '$workspace_version'" >&2
  exit 1
fi

./tools/build-dll.sh

archive="netrunner-${tag}-windows-x64.zip"
rm -f dist/netrunner-*-windows-x64.zip dist/SHA256SUMS

python3 - "$tag" "dist/$archive" <<'EOF'
import sys, zipfile

tag, out_zip = sys.argv[1], sys.argv[2]

install_txt = f"""netrunner {tag} - SnowRunner Co-op Netcode Mod
=============================================

Install on BOTH the host and every joining friend.

Windows:
  1. Copy version.dll into:
     <SteamLibrary>\\steamapps\\common\\SnowRunner\\Sources\\Bin\\
  2. Launch SnowRunner normally.

Linux / Steam Deck (Proton):
  1. Copy version.dll into:
     ~/.local/share/Steam/steamapps/common/SnowRunner/Sources/Bin/
  2. In Steam, open SnowRunner -> Properties -> Launch Options and set:
     WINEDLLOVERRIDES="version=n,b" %command%
  3. Launch SnowRunner normally.

Optional configuration:
  Built-in defaults work zero-config. To customize settings or enable
  virtual LAN / Tailscale mode, copy netrunner.example.toml to
  netrunner.toml in Sources/Bin/ and edit it.

Verify:
  Check Sources/Bin/netrunner.log after launch for:
    netrunner: initialization complete

Uninstall:
  Delete version.dll (and netrunner.log / netrunner.toml) from Sources/Bin/
  and remove the Steam launch option on Linux.
"""

def add_bytes(zf: zipfile.ZipFile, name: str, data: bytes) -> None:
    info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    zf.writestr(info, data)

with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    add_bytes(zf, "version.dll", open("dist/version.dll", "rb").read())
    add_bytes(zf, "netrunner.example.toml", open("netrunner.example.toml", "rb").read())
    add_bytes(zf, "INSTALL.txt", install_txt.encode("utf-8"))
    add_bytes(zf, "LICENSE", open("LICENSE", "rb").read())
EOF

(
  cd dist
  sha256sum "version.dll" "$archive" > SHA256SUMS
  sha256sum --check SHA256SUMS
)

echo "Packaged release artifacts in dist/: version.dll, $archive, SHA256SUMS"
