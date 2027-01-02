#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

echo "==> Host integration tests (netrunner-core)"
cargo test -p netrunner-core --test '*'

echo "==> Building Windows x64 E2E test host"
cargo zigbuild --release --target x86_64-pc-windows-gnu -p netrunner-test-host

if command -v wine >/dev/null 2>&1; then
  echo "==> Running Wine end-to-end proxy DLL suite"
  tmp_root="$(mktemp -d)"
  trap 'rm -rf "$tmp_root"' EXIT

  export WINEPREFIX="$PWD/.wine-test"
  export WINEDEBUG="-all"
  export WINEDLLOVERRIDES="version=n,b;mscoree,mshtml="

  run_case() {
    local name="$1"
    local dir="$tmp_root/$name"
    mkdir -p "$dir"
    cp dist/version.dll "$dir/version.dll"
    cp target/x86_64-pc-windows-gnu/release/netrunner-test-host.exe "$dir/netrunner-test-host.exe"
    if [[ -n "${2:-}" ]]; then
      printf '%s\n' "$2" > "$dir/netrunner.toml"
    fi
    local out
    out="$(wine "$dir/netrunner-test-host.exe")"
    if ! grep -q "NETRUNNER_TEST_HOST_OK" <<<"$out"; then
      echo "case '$name' did not report NETRUNNER_TEST_HOST_OK: $out" >&2
      return 1
    fi
    printf '%s\n' "$out" > "$dir/host.stdout"
    printf '%s' "$dir"
  }

  # Case 1: Built-in defaults, VERSION.dll forwarding, live Redstone xref probe, logger redirection, and IAT hooks
  dir1="$(run_case default)"
  grep -q "netrunner: initialization complete" "$dir1/netrunner.log"
  grep -q "cvar.configured: RedstoneGlobals.PacketPayloadSize = 1100" "$dir1/netrunner.log"
  grep -q "probe.xref: anchor=RedstoneGlobals.DebugDisableTimeout " "$dir1/netrunner.log"
  grep -q "probe.xref: anchor=RedstoneGlobals.PacketPayloadSize " "$dir1/netrunner.log"
  grep -q "probe.xref: anchor=MR2/LegacyLog " "$dir1/netrunner.log"
  grep -q "NETRUNNER_LOGGER_STATS binlog_hits=0 orig_log_v_hits=0" "$dir1/host.stdout"
  grep -q "hook.installed: game log_v " "$dir1/netrunner.log"
  grep -q "hook.installed: game binlog_gate " "$dir1/netrunner.log"
  ! grep -q "hook.installed: game log_b " "$dir1/netrunner.log"
  grep -q "game\[L3 redstone/session\] Session DisconnectPeer() called for peer peer-1, reason CHANNEL_TIMEOUT" "$dir1/netrunner.log"
  grep -q "game\[L3 redstone/session\] Session DisconnectPeer() called for peer peer-2, reason REMOTE_CHANNEL_TIMEOUT" "$dir1/netrunner.log"
  grep -q "game\[L3 network/stun\] NatInfo: type 3, mapped 198.51.100.7:48881" "$dir1/netrunner.log"
  ! grep -q "network/binlog/packet" "$dir1/netrunner.log"
  ! grep -q "redstone/transport/socket" "$dir1/netrunner.log"
  ! grep -q "network/time_sync" "$dir1/netrunner.log"
  ! grep -q "game/strings" "$dir1/netrunner.log"
  grep -q "iat.installed: IPHLPAPI.DLL!GetAdaptersInfo" "$dir1/netrunner.log"
  grep -q "iat.installed: WS2_32.dll!bind" "$dir1/netrunner.log"
  grep -q "iat.installed: WS2_32.dll!setsockopt" "$dir1/netrunner.log"
  grep -q "iat.installed: WS2_32.dll!sendto" "$dir1/netrunner.log"
  grep -q "iat.installed: WS2_32.dll!recvfrom" "$dir1/netrunner.log"
  grep -q "adapter.seen:" "$dir1/netrunner.log"
  grep -q "udp.harden: connreset_disabled=" "$dir1/netrunner.log"
  grep -q "udp.sockopt: SO_RCVBUF clamped 65536 -> 1048576" "$dir1/netrunner.log"
  grep -q "udp.bind: local_addr=127.0.0.1:48881" "$dir1/netrunner.log"
  grep -q "udp.peer: addr=127.0.0.1:48881 first_seen=tx" "$dir1/netrunner.log"
  grep -q "udp.max_payload: dir=tx bytes=1100 proxy_mtu_risk=false" "$dir1/netrunner.log"
  grep -q "udp.max_payload: dir=rx bytes=1100 proxy_mtu_risk=false" "$dir1/netrunner.log"

  # Case 2: Custom netrunner.toml overrides log_file and cvars
  dir2="$(run_case custom 'log_file = "custom.log"
[cvars]
"RedstoneGlobals.PacketPayloadSize" = 1024')"
  grep -q "cvar.configured: RedstoneGlobals.PacketPayloadSize = 1024" "$dir2/custom.log"
  grep -q "netrunner: initialization complete" "$dir2/custom.log"

  # Case 3: Disabled via config still forwards VERSION.dll cleanly and skips probing
  dir3="$(run_case disabled 'enabled = false')"
  grep -q "disabled by configuration" "$dir3/netrunner.log"
  ! grep -q "probe.summary:" "$dir3/netrunner.log"
  grep -q "NETRUNNER_LOGGER_STATS binlog_hits=3 " "$dir3/host.stdout"

  # Case 4: Malformed / unsafe config fails open with defaults and logs warning
  dir4="$(run_case invalid 'log_file = "../escape.log"')"
  grep -q "warn: invalid " "$dir4/netrunner.log"
  grep -q "netrunner: initialization complete" "$dir4/netrunner.log"

  # Case 5: max_log_bytes = 0 runs cleanly without creating any log file on disk
  dir5="$(run_case nolog 'max_log_bytes = 0')"
  [[ ! -e "$dir5/netrunner.log" ]]

  # Case 6: log_udp_telemetry = false still hooks bind for CVar reapply without UDP send/recv hooks
  dir6="$(run_case notelem 'log_udp_telemetry = false')"
  grep -q "iat.installed: WS2_32.dll!bind" "$dir6/netrunner.log"
  ! grep -q "iat.installed: WS2_32.dll!sendto" "$dir6/netrunner.log"
  ! grep -q "udp.bind:" "$dir6/netrunner.log"

  echo "==> Wine E2E suite passed (6/6 cases)"
else
  if [[ "${NETRUNNER_REQUIRE_WINE:-0}" == "1" ]]; then
    echo "wine is required when NETRUNNER_REQUIRE_WINE=1" >&2
    exit 1
  fi
  echo "==> wine not installed; skipping Wine E2E execution (Windows artifacts built and verified)"
fi
