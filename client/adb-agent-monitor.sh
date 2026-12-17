#!/bin/bash
# SPDX-FileCopyrightText: 2026 trollkillerin
# SPDX-License-Identifier: GPL-3.0-only
# ADB wrapper that reports every command to the ADB Agent Monitor app.
#
# Use it exactly like adb:
#     ./adb-agent-monitor.sh connect 127.0.0.1:5555
#     ./adb-agent-monitor.sh -s 127.0.0.1:5555 shell getprop ro.build.id
# It may be symlinked into PATH: send.py is resolved relative to the
# real location of this script, following symlinks.
#
# Every invocation emits command_start plus a *_end event (argv as a JSON
# list, stdout and stderr separately, exit code; failed connects and
# disconnects included, and a reconnection refused by the gate below
# still emits command_start plus its *_end event with exit 1, so the
# attempt is on the record even though adb never ran). Stdout/stderr are streamed live, separately, to
# the wrapper's stdout/stderr. Limitation: while capturing, adb's
# stdout/stderr are pipes, not a TTY, so adb may disable colours or
# progress bars and interactive `adb shell` loses TTY features (it still
# works line-by-line). Events are queued locally and delivered by
# send.py; monitoring problems warn on stderr but never change adb's own
# output or exit code. Ctrl-C/SIGTERM are forwarded to adb and the
# *_end event is still emitted (exit 130/143).
#
# Reconnecting after the user pressed "Disconnect all clients" in the
# app requires an explicit human decision. The gate parses adb global
# options (-s/-t/-H/-P/-L/--host/--port/... in separate, attached or
# =value form) and applies to connect, pair, tcpip and reconnect
# (disconnect is always allowed):
#     ADB_AGENT_MONITOR_FORCE=1 ./adb-agent-monitor.sh connect 127.0.0.1:5555
# FORCE must be exactly "1", from the environment only (never from
# config.env). Only then is allow_connect sent, synchronously: the
# local block is cleared and adb runs only after the server confirms
# (explicit JSON confirmation from allow_connect and /blocked).
# Without FORCE a reconnect likewise proceeds only on an explicit
# server confirmation that the block is off: if the server still
# reports the block (423/blocked:true only counts with the
# authenticated protocol body; a bare claim from a wrong endpoint
# sets no .blocked and the other endpoints are tried), cannot be
# reached, answers unconfirmed, or send.py/python3 is
# unavailable, the reconnect is refused (fail-closed) even when
# no local .blocked flag is recorded, and a bogus reconnection
# target is refused before allow_connect. Disconnect targets are
# normalized like connect (missing port -> :5555) before being
# compared with .connected, so `disconnect 127.0.0.1` clears a
# stored 127.0.0.1:5555.
# Never set FORCE
# automatically. The block gates only those reconnection
# subcommands: ordinary commands still run and are recorded while
# blocked, events/presence are accepted with blocked:true, and an
# ordinary command to a target that verifies as ADB state "device"
# (adb get-state/devices) recreates .connected even if it was
# absent, so presence resumes without lifting the block.
#
# Configuration (environment, or ~/.adb-agent-monitor/config.env;
# environment wins; the file is parsed by send.py with an allowlist and
# is never sourced/evaluated by this shell -- see config.example.env):
#     ADB_AGENT_MONITOR_ADB    Path to the adb binary (default: adb in PATH)
#     ADB_AGENT_MONITOR_HOME   State directory (environment only;
#                              default: ~/.adb-agent-monitor)
#     ADB_AGENT_MONITOR_LOG    Optional local log file (forge-resistant
#                              JSON headers + prefixed output lines;
#                              rotated at 16 MiB, 3 rotations kept)
# State/spool directories are mode 700 and event/flag/config/token
# files mode 600; the caller's umask is restored for adb itself.
set -o pipefail

ORIG_UMASK="$(umask)"
umask 077
export ADB_AGENT_MONITOR_UMASK="$ORIG_UMASK"

resolve_path() {
  local p="$1" target dir
  while [ -L "$p" ]; do
    target="$(readlink "$p")" || break
    case "$target" in
      /*) p="$target" ;;
      *) dir="$(cd "$(dirname "$p")" 2>/dev/null && pwd -P)"
         p="$dir/$target" ;;
    esac
  done
  printf '%s\n' "$p"
}

SCRIPT_PATH="$(resolve_path "${BASH_SOURCE[0]:-$0}")"
SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" 2>/dev/null && pwd -P)"
SEND="$SCRIPT_DIR/send.py"
[ -L "$SEND" ] && SEND="$(resolve_path "$SEND")"
PYTHON="$(command -v python3 2>/dev/null || true)"

# Home resolution mirrors send.py: an empty or relative $HOME is
# ignored (never state under "/" or the current directory) and the
# passwd entry is the fallback; an empty ADB_AGENT_MONITOR_HOME
# means unset, and a relative one is made absolute once, here.
HOME_DIR=""
case "${HOME:-}" in
  /*) HOME_DIR="$HOME" ;;
esac
if [ -z "$HOME_DIR" ]; then
  HOME_DIR="$(getent passwd "$(id -u)" 2>/dev/null | cut -d: -f6)"
  case "$HOME_DIR" in
    /*) ;;
    *) HOME_DIR="" ;;
  esac
fi
STATE_HOME_UNRESOLVED=0
if [ -n "${ADB_AGENT_MONITOR_HOME:-}" ]; then
  STATE_HOME="$ADB_AGENT_MONITOR_HOME"
  case "$STATE_HOME" in
    /*) ;;
    *) STATE_HOME="$PWD/$STATE_HOME" ;;
  esac
elif [ -n "$HOME_DIR" ]; then
  STATE_HOME="$HOME_DIR/.adb-agent-monitor"
else
  # No home anywhere: fail closed on a fixed nonexistent path
  # instead of writing state into the cwd or "/".
  STATE_HOME="/nonexistent/adb-agent-monitor"
  STATE_HOME_UNRESOLVED=1
fi
SPOOL="$STATE_HOME/spool"
export ADB_AGENT_MONITOR_HOME="$STATE_HOME"
# Never mkdir/chmod through a symlink or write state through one: a
# planted link where the state/spool/dead-letter directory belongs
# would redirect chmod and event files wherever it points. Unsafe
# state degrades monitoring (send.py also refuses it); adb still runs,
# and a .blocked flag still fails closed below.
STATE_SAFE=1
[ "$STATE_HOME_UNRESOLVED" = 1 ] && STATE_SAFE=0
for state_dir in "$STATE_HOME" "$SPOOL" "$SPOOL/dead-letter"; do
  if [ -L "$state_dir" ] || { [ -e "$state_dir" ] && [ ! -d "$state_dir" ]; }; then
    STATE_SAFE=0
  fi
done
if [ "$STATE_SAFE" = 1 ]; then
  mkdir -p "$SPOOL/dead-letter" 2>/dev/null
  for state_dir in "$STATE_HOME" "$SPOOL" "$SPOOL/dead-letter"; do
    [ -d "$state_dir" ] && [ ! -L "$state_dir" ] && \
      chmod 700 "$state_dir" 2>/dev/null
  done
  for state_file in "$STATE_HOME/config.env" "$STATE_HOME/token"; do
    [ -f "$state_file" ] && [ ! -L "$state_file" ] && \
      chmod 600 "$state_file" 2>/dev/null
  done
fi

SEND_AVAILABLE=0
if [ -n "$PYTHON" ] && [ -r "$SEND" ]; then
  # Liveness probe: a broken send.py must degrade to "not monitored"
  # (adb runs directly, rc preserved), never break adb itself.
  if [ "$("$PYTHON" "$SEND" health 2>/dev/null)" = "ok" ]; then
    SEND_AVAILABLE=1
  fi
fi

# Load config.env through send.py's parser (single source of truth).
# Environment variables that are already set win over the file.
if [ "$SEND_AVAILABLE" = 1 ] && [ "$STATE_SAFE" = 1 ] && [ -f "$STATE_HOME/config.env" ] && [ ! -L "$STATE_HOME/config.env" ]; then
  cfg_tmp="$(mktemp "$SPOOL/.config.XXXXXX" 2>/dev/null || true)"
  if [ -n "$cfg_tmp" ]; then
    if "$PYTHON" "$SEND" config-nul > "$cfg_tmp"; then
      while IFS= read -r -d '' cfg_key && IFS= read -r -d '' cfg_value; do
        case "$cfg_key" in
          ADB_AGENT_MONITOR_EVENT_URLS|ADB_AGENT_MONITOR_AGENT_IP|\
          ADB_AGENT_MONITOR_TOKEN_FILE|ADB_AGENT_MONITOR_AGENT_NAME|\
          ADB_AGENT_MONITOR_LOGO|ADB_AGENT_MONITOR_IDLE|\
          ADB_AGENT_MONITOR_WORKING|ADB_AGENT_MONITOR_ADB|\
          ADB_AGENT_MONITOR_LOG|ADB_AGENT_MONITOR_TIMEOUT)
            if [ -z "${!cfg_key+x}" ]; then
              # Not exported: config values must not leak into adb's
              # environment. send.py reads config.env itself.
              printf -v "$cfg_key" '%s' "$cfg_value"
            fi
            ;;
        esac
      done < "$cfg_tmp"
    fi
    rm -f "$cfg_tmp"
  fi
fi

ADB_BIN="${ADB_AGENT_MONITOR_ADB:-adb}"
case "$ADB_BIN" in
  "~") [ -n "$HOME_DIR" ] && ADB_BIN="$HOME_DIR" ;;
  "~/"*) [ -n "$HOME_DIR" ] && ADB_BIN="$HOME_DIR/${ADB_BIN#~/}" ;;
esac

# --- Parse adb global options to find the real subcommand -------------
args=("$@")
subcommand=""
sub_target=""
serial_target=""
i=0
while [ "$i" -lt "${#args[@]}" ]; do
  arg="${args[$i]}"
  case "$arg" in
    --)
      i=$((i + 1))
      [ "$i" -lt "${#args[@]}" ] && subcommand="${args[$i]}"
      break
      ;;
    -h|--help|--version)
      break ;;  # terminal options: no subcommand follows
    -a|-d|-e|--exit-on-write-error|--no-reconnect)
      i=$((i + 1)) ;;
    -s|-t|-H|-P|-L|--one-device|--host|--port|--serial|--transport-id|--socket)
      case "$arg" in
        -s|--serial|--one-device)
          [ $((i + 1)) -lt "${#args[@]}" ] && serial_target="${args[$((i + 1))]}" ;;
      esac
      i=$((i + 2)) ;;  # option + separate value
    --one-device=*|--host=*|--port=*|--serial=*|--transport-id=*|--socket=*)
      case "$arg" in
        --serial=*|--one-device=*) serial_target="${arg#*=}" ;;
      esac
      i=$((i + 1)) ;;
    -[ade]*[stHPL])
      case "$arg" in
        *s) [ $((i + 1)) -lt "${#args[@]}" ] && serial_target="${args[$((i + 1))]}" ;;
      esac
      i=$((i + 2)) ;;  # combined flags ending in a value option: -ds X
    -[stHPL]*|-[ade]*[stHPL]*)
      if [[ "$arg" =~ ^-[ade]*s(.+)$ ]]; then
        serial_target="${BASH_REMATCH[1]}"
      fi
      i=$((i + 1)) ;;  # attached value: -sX, -Hhost, -P5037, -dsX
    -[ade]*)
      i=$((i + 1)) ;;  # combined flag-only: -ad
    -*)
      # Unknown global option: do not consume the next token (it might
      # be a connection subcommand). Failing closed on the block is
      # preferable to letting an unrecognised option smuggle one past.
      i=$((i + 1)) ;;
    *)
      subcommand="$arg"
      break
      ;;
  esac
done
if [ -n "$subcommand" ] && [ $((i + 1)) -lt "${#args[@]}" ]; then
  case "${args[$((i + 1))]}" in
    -*) sub_target="" ;;
    *) sub_target="${args[$((i + 1))]}" ;;
  esac
fi

case "$subcommand" in
  connect) end_type="connect_end" ;;
  disconnect) end_type="disconnect_end" ;;
  pair) end_type="pair_end" ;;
  tcpip) end_type="tcpip_end" ;;
  reconnect) end_type="reconnect_end" ;;
  *) end_type="command_end" ;;
esac

FORCE=0
[ "${ADB_AGENT_MONITOR_FORCE:-}" = "1" ] && FORCE=1

CMDID=""
if [ -r /proc/sys/kernel/random/uuid ]; then
  CMDID="$(tr -d '-' < /proc/sys/kernel/random/uuid)"
fi
[ -n "$CMDID" ] || CMDID="$(date +%s)-$$-$RANDOM"

capture_dir=""
out_file="" err_file="" meta_file=""

emit_warned=0
emit_event() {
  # $1 type, $2 rc, rest = adb argv
  local ev_type="$1" ev_rc="$2"; shift 2
  [ "$SEND_AVAILABLE" = 1 ] || return 1
  if ! "$PYTHON" "$SEND" emit --type "$ev_type" --rc "$ev_rc" \
        --command-id "$CMDID" --out "$out_file" --err "$err_file" \
        --meta "$meta_file" -- "$@"; then
    if [ "$emit_warned" = 0 ]; then
      emit_warned=1
      echo "adb-agent-monitor: warning: could not queue the monitoring event; this command may NOT be monitored." >&2
    fi
    return 1
  fi
}

log_event() {
  # $1 phase, $2 rc, rest = adb argv
  local log_phase="$1" log_rc="$2"; shift 2
  [ "$SEND_AVAILABLE" = 1 ] || return 1
  [ -n "${ADB_AGENT_MONITOR_LOG:-}" ] || return 0
  "$PYTHON" "$SEND" log-event --phase "$log_phase" --type "$end_type" --rc "$log_rc" \
    --command-id "$CMDID" --out "$out_file" --err "$err_file" \
    --meta "$meta_file" -- "$@" || \
    echo "adb-agent-monitor: warning: could not write the local log." >&2
}

record_gate_rejected() {
  # A reconnection refused by the gate never runs adb, but the
  # attempt itself is exactly what the monitor exists to record:
  # queue command_start + the *_end event with exit 1 (delivery
  # continues while blocked, confirmed with blocked:true) and the
  # matching log entries, before exiting.
  [ "$SEND_AVAILABLE" = 1 ] || return 0
  log_event start 0 "$@"
  emit_event command_start 0 "$@"
  emit_event "$end_type" 1 "$@"
  log_event end 1 "$@"
}

# --- Reconnection gate -------------------------------------------------
case "$subcommand" in
  connect|pair|tcpip|reconnect)
    if [ "$SEND_AVAILABLE" = 1 ]; then
      if [ "$FORCE" = 1 ]; then
        "$PYTHON" "$SEND" gate --force -- "$@"
      else
        "$PYTHON" "$SEND" gate -- "$@"
      fi
      gate_rc=$?
      if [ "$gate_rc" = 10 ]; then
        echo "Blocked: 'Disconnect all clients' was pressed in ADB Agent Monitor." >&2
        echo "Reconnect only on the user's explicit order, with ADB_AGENT_MONITOR_FORCE=1 (exactly 1)." >&2
        record_gate_rejected "$@"
        exit 1
      elif [ "$gate_rc" = 11 ]; then
        record_gate_rejected "$@"
        exit 1  # gate already explained; block kept, adb not run
      elif [ "$gate_rc" != 0 ]; then
        # Fail-closed: any gate failure refuses the reconnect,
        # with or without a local .blocked flag.
        echo "adb-agent-monitor: reconnection gate failed; not reconnecting." >&2
        record_gate_rejected "$@"
        exit 1
      fi
    else
      echo "Blocked: send.py/python3 is unavailable, so the server cannot" >&2
      echo "confirm reconnection is allowed; failing closed, not reconnecting." >&2
      exit 1
    fi
    ;;
esac

# --- Monitoring prerequisites (warn, never change adb's result) -------
if [ "$SEND_AVAILABLE" != 1 ]; then
  echo "adb-agent-monitor: warning: send.py or python3 unavailable; this command is NOT monitored." >&2
elif ! "$PYTHON" "$SEND" check; then
  echo "adb-agent-monitor: warning: monitoring is degraded (see above); the command still runs and events queue if possible." >&2
fi

if [ "$SEND_AVAILABLE" = 1 ] && [ "$STATE_SAFE" = 1 ]; then
  # Bound orphan .capture.* dirs from killed wrappers (dead-owner/
  # quota cleanup; active captures are never deleted). Only pay
  # the extra python startup when dirs are actually piling up;
  # flush/daemon cleanup handles the rest.
  capture_count=0
  for capture_existing in "$SPOOL"/.capture.*; do
    [ -e "$capture_existing" ] || [ -L "$capture_existing" ] || continue
    capture_count=$((capture_count + 1))
  done
  if [ "$capture_count" -gt 8 ]; then
    "$PYTHON" "$SEND" cleanup-captures >/dev/null 2>&1 || true
  fi
  capture_dir="$(mktemp -d "$SPOOL/.capture.XXXXXX" 2>/dev/null || true)"
  if [ -n "$capture_dir" ]; then
    chmod 700 "$capture_dir" 2>/dev/null
    out_file="$capture_dir/stdout"
    err_file="$capture_dir/stderr"
    meta_file="$capture_dir/meta.json"
    : > "$out_file"; : > "$err_file"; : > "$meta_file"
    # Owner marker so cleanup can tell this active capture from an
    # orphan left by a killed wrapper: pid, /proc starttime, epoch.
    owner_start="$(awk '{print $22}' "/proc/$$/stat" 2>/dev/null || echo 0)"
    printf '%s %s %s\n' "$$" "${owner_start:-0}" "$(date +%s)" \
      > "$capture_dir/.owner" 2>/dev/null
    chmod 600 "$out_file" "$err_file" "$meta_file" \
      "$capture_dir/.owner" 2>/dev/null
  fi
fi

# command_start carries no output; use empty capture files for it.
if [ "$SEND_AVAILABLE" = 1 ]; then
  log_event start 0 "$@"
  emit_event command_start 0 "$@"
fi

# --- Run adb, streaming stdout/stderr separately -----------------------
interrupted=""
child_pid=""
on_signal() {
  interrupted="$1"
  if [ -n "$child_pid" ]; then
    kill -"$1" "$child_pid" 2>/dev/null
  fi
}
trap 'on_signal INT' INT
trap 'on_signal TERM' TERM

umask "$ORIG_UMASK"
if [ "$SEND_AVAILABLE" = 1 ] && [ -n "$capture_dir" ]; then
  # <&0 keeps the real stdin (background jobs would otherwise get
  # /dev/null); run-capture streams and captures, forwards signals,
  # and restores the caller's umask for adb itself.
  "$PYTHON" "$SEND" run-capture --out "$out_file" --err "$err_file" \
    --meta "$meta_file" -- "$ADB_BIN" "$@" <&0 &
else
  "$ADB_BIN" "$@" <&0 &
fi
child_pid=$!
rc=0
while :; do
  wait "$child_pid"
  rc=$?
  kill -0 "$child_pid" 2>/dev/null || break
done
child_pid=""
trap - INT TERM
umask 077

if [ "$interrupted" = "INT" ]; then
  rc=130
elif [ "$interrupted" = "TERM" ]; then
  rc=143
fi

# --- Connection state ---------------------------------------------------
# .connected: line 1 = target, line 2 = epoch of last verification
# (connect, or a later wrapper command/daemon check that verified
# the target is ADB state "device" via adb get-state/devices).
# Recording the reconnection block never deletes it. send.py expires
# a flag nobody refreshed within its TTL instead of claiming
# presence for a connection dropped outside the wrapper. Writes
# never follow a planted symlink/FIFO: the flag is unlinked first
# and recreated with noclobber under umask 077.
valid_port_shell() {
  # ASCII digits, at most 5 (a longer digit string would overflow
  # bash arithmetic and could wrap into range), 1-65535.
  local port="$1"
  case "$port" in ''|*[!0-9]*) return 1 ;; esac
  [ "${#port}" -le 5 ] || return 1
  [ "$((10#$port))" -ge 1 ] && [ "$((10#$port))" -le 65535 ]
}
valid_ipv4_shell() {
  local host="$1" part
  local -a parts
  IFS='.' read -r -a parts <<< "$host"
  [ "${#parts[@]}" = 4 ] || return 1
  for part in "${parts[@]}"; do
    case "$part" in ''|*[!0-9]*|0?*) return 1 ;; esac
    [ "${#part}" -le 3 ] || return 1
    [ "$((10#$part))" -le 255 ] || return 1
  done
  return 0
}
valid_host_shell() {
  # Mirror of send.py _valid_host_or_serial: dot-separated labels
  # of [A-Za-z0-9_-], no empty label, no label starting/ending
  # with a hyphen; an all-numeric dotted name must be real IPv4.
  local host="$1" label
  local -a labels
  [ -n "$host" ] && [ "${#host}" -le 253 ] || return 1
  case "$host" in
    *[!0-9.]*)
      case "$host" in .*|*.|*..*) return 1 ;; esac
      IFS='.' read -r -a labels <<< "$host"
      for label in "${labels[@]}"; do
        case "$label" in ''|-*|*-|*[!A-Za-z0-9_-]*) return 1 ;; esac
      done
      return 0 ;;
    *)
      valid_ipv4_shell "$host" ;;
  esac
}
valid_ipv6_shell() {
  # Mirror of send.py valid_adb_target's bracketed-IPv6 check
  # (ipaddress parsing): hex groups, at most one "::", an IPv4
  # tail counting as two groups, optional %zone.
  local addr="$1" zone="" group groups=0 compressed=0
  local -a parts
  case "$addr" in
    *%*)
      zone="${addr#*%}"
      addr="${addr%%\%*}"
      case "$zone" in ''|*[!A-Za-z0-9_.-]*) return 1 ;; esac
      ;;
  esac
  case "$addr" in
    ''|*[!0-9A-Fa-f:.]*|*:::*|*::*::*) return 1 ;;
    :*) case "$addr" in ::*) ;; *) return 1 ;; esac ;;
  esac
  case "$addr" in
    *:) case "$addr" in *::) ;; *) return 1 ;; esac ;;
  esac
  case "$addr" in *::*) compressed=1 ;; esac
  case "$addr" in *:*) ;; *) return 1 ;; esac
  IFS=':' read -r -a parts <<< "$addr"
  local idx=0 last=$(( ${#parts[@]} - 1 ))
  for group in "${parts[@]}"; do
    if [ -z "$group" ]; then
      [ "$compressed" = 1 ] || return 1
    elif [ "$idx" = "$last" ]; then
      case "$group" in
        *.*)
          valid_ipv4_shell "$group" || return 1
          groups=$((groups + 2)) ;;
        *)
          [ "${#group}" -le 4 ] || return 1
          groups=$((groups + 1)) ;;
      esac
    else
      case "$group" in *.*) return 1 ;; esac
      [ "${#group}" -le 4 ] || return 1
      groups=$((groups + 1))
    fi
    idx=$((idx + 1))
  done
  if [ "$compressed" = 1 ]; then
    [ "$groups" -le 7 ]
  else
    [ "$groups" = 8 ]
  fi
}
valid_target_shell() {
  # Shell-side target check mirroring send.py valid_adb_target()
  # exactly (send.py is authoritative when available; this is the
  # fallback when it is not, and the two must not diverge):
  # serial/hostname, host:port, [IPv6](:port) with optional zone.
  # Rejects whitespace/control/bidi characters (which would
  # corrupt or spoof .connected), leading dashes and bogus ports.
  local t="$1" host="" port="" addr=""
  [ -n "$t" ] && [ "${#t}" -le 255 ] || return 1
  case "$t" in
    -*|*[[:space:]]*|*[[:cntrl:]]*) return 1 ;;
    *$'\xd8\x9c'*|*$'\xe2\x80\x8b'*|*$'\xe2\x80\x8c'*|\
    *$'\xe2\x80\x8d'*|*$'\xe2\x80\x8e'*|*$'\xe2\x80\x8f'*|\
    *$'\xe2\x80\xa8'*|*$'\xe2\x80\xa9'*|*$'\xe2\x80\xaa'*|\
    *$'\xe2\x80\xab'*|*$'\xe2\x80\xac'*|*$'\xe2\x80\xad'*|\
    *$'\xe2\x80\xae'*|*$'\xe2\x81\xa0'*|*$'\xe2\x81\xa6'*|\
    *$'\xe2\x81\xa7'*|*$'\xe2\x81\xa8'*|*$'\xe2\x81\xa9'*|\
    *$'\xef\xbb\xbf'*) return 1 ;;
  esac
  case "$t" in
    '['*']')
      addr="${t:1:${#t}-2}"
      valid_ipv6_shell "$addr" ;;
    '['*']:'*)
      addr="${t%%]*}"
      addr="${addr:1}"
      port="${t##*:}"
      valid_ipv6_shell "$addr" && valid_port_shell "$port" ;;
    *'['*|*']'*) return 1 ;;
    *:*)
      case "$t" in *:*:*) return 1 ;; esac  # bare IPv6: not a serial
      host="${t%:*}"
      port="${t##*:}"
      valid_host_shell "$host" && valid_port_shell "$port" ;;
    *)
      valid_host_shell "$t" ;;
  esac
}
normalize_target_shell() {
  # $1 = kind (connect|disconnect), $2 = target. Print the
  # canonical host:port / [IPv6]:port, normalized exactly like
  # send.py normalize_connect_target()/normalize_disconnect_
  # target(): a missing port defaults to 5555 (127.0.0.1 ->
  # 127.0.0.1:5555, [::1] -> [::1]:5555, phone.local ->
  # phone.local:5555), a bare IPv6 literal is bracketed, an mDNS
  # name keeps its form. Print nothing for a bogus target (and
  # for disconnect's empty disconnect-everything target, which
  # the caller handles before calling this).
  local kind="$1" t="$2" addr=""
  [ -n "$t" ] || return 0
  if [ "$SEND_AVAILABLE" = 1 ]; then
    "$PYTHON" "$SEND" valid-target --kind "$kind" -- "$t" \
      2>/dev/null || true
    return 0
  fi
  # Shell fallback mirroring send.py (send.py unavailable).
  case "$t" in
    '['*']')
      addr="${t:1:${#t}-2}"
      valid_ipv6_shell "$addr" && printf '%s:5555\n' "$t" ;;
    '['*']:'*)
      valid_target_shell "$t" && printf '%s\n' "$t" ;;
    *'['*|*']'*) ;;
    *._tcp)
      valid_target_shell "$t" && printf '%s\n' "$t" ;;
    *:*:*)
      # Bare IPv6 literal (optionally with a zone id).
      valid_ipv6_shell "$t" && printf '[%s]:5555\n' "$t" ;;
    *:*)
      valid_target_shell "$t" && printf '%s\n' "$t" ;;
    *)
      valid_target_shell "$t" && printf '%s:5555\n' "$t" ;;
  esac
  return 0
}
write_connected() {
  [ "$STATE_SAFE" = 1 ] || return 0
  # Never store a bogus target: .connected drives presence claims.
  if [ "$SEND_AVAILABLE" = 1 ]; then
    "$PYTHON" "$SEND" valid-target --kind target -- "$1" \
      >/dev/null 2>&1 || return 0
  else
    valid_target_shell "$1" || return 0
  fi
  rm -f "$SPOOL/.connected" 2>/dev/null
  ( set -C; printf '%s\n%s\n' "$1" "$(date +%s)" > "$SPOOL/.connected" ) \
    2>/dev/null
  [ -f "$SPOOL/.connected" ] && [ ! -L "$SPOOL/.connected" ] && \
    chmod 600 "$SPOOL/.connected" 2>/dev/null
  return 0
}
verify_connected_target() {
  # $1 = target. Recreate/refresh .connected only when adb verifies
  # the target is state "device"; remove it on a definitive
  # non-device answer; keep it when verification is inconclusive.
  # Never changes the wrapped command's exit code. send.py caches a
  # verification for a few seconds and bounds each adb call, so
  # this does not add an adb round-trip (or stacked timeouts) to
  # every wrapper command; the shell fallback does the same.
  local target="$1" state="" devices_out="" devices_rc=0
  local stored="" stamp="" now="" timeout_bin=""
  [ -n "$target" ] || return 0
  [ "$STATE_SAFE" = 1 ] || return 0
  # Cache: same target verified within the last 20 seconds needs
  # neither an adb round-trip nor a send.py startup.
  if valid_target_shell "$target" && \
     [ -f "$SPOOL/.connected" ] && [ ! -L "$SPOOL/.connected" ]; then
    { IFS= read -r stored; IFS= read -r stamp; } \
      < "$SPOOL/.connected" 2>/dev/null
    now="$(date +%s)"
    case "$stamp" in ''|*[!0-9]*) stamp=0 ;; esac
    if [ "$stored" = "$target" ] && [ "$stamp" -gt 0 ] && \
       [ $((now - stamp)) -ge 0 ] && [ $((now - stamp)) -le 20 ]; then
      return 0
    fi
  fi
  if [ "$SEND_AVAILABLE" = 1 ]; then
    ADB_AGENT_MONITOR_ADB="$ADB_BIN" "$PYTHON" "$SEND" \
      verify-connected --target "$target" >/dev/null 2>&1
    return 0
  fi
  valid_target_shell "$target" || return 0
  command -v timeout >/dev/null 2>&1 && timeout_bin="timeout 1"
  state="$($timeout_bin "$ADB_BIN" -s "$target" get-state \
    2>/dev/null | head -n 1)"
  if [ "$state" = "device" ]; then
    write_connected "$target"
    return 0
  fi
  case "$state" in
    offline|unauthorized|bootloader|recovery|sideload|host|unknown)
      rm -f "$SPOOL/.connected"; return 0 ;;
  esac
  # Only fall back to `adb devices` when get-state actually ran;
  # a timeout/missing adb is inconclusive, not a second wait.
  [ -n "$state" ] || return 0
  devices_out="$($timeout_bin "$ADB_BIN" devices 2>/dev/null)" \
    || devices_rc=$?
  if [ "$devices_rc" = 0 ]; then
    state="$(printf '%s\n' "$devices_out" | \
      awk -v t="$target" '$1 == t {print $2; exit}')"
    if [ "$state" = "device" ]; then
      write_connected "$target"
    else
      rm -f "$SPOOL/.connected"
    fi
  fi
  return 0
}
case "$subcommand" in
  connect)
    # adb connect exits 0 even on failure: trust the output text,
    # and only for the exact normalized target ([IPv6]:port,
    # host:5555 when the port was omitted, mDNS name as-is). A
    # bogus target was already refused by the gate and is never
    # written to .connected.
    normalized="$(normalize_target_shell connect "$sub_target")"
    if [ -n "$normalized" ] && [ -n "$out_file" ] && \
       grep -a -h -x -F \
         -e "connected to $normalized" \
         -e "already connected to $normalized" \
         -e "connected to $sub_target" \
         -e "already connected to $sub_target" \
         "$out_file" "$err_file" >/dev/null 2>&1; then
      write_connected "$normalized"
    fi
    ;;
  reconnect)
    # adb reconnect [offline|device] has no host target: never
    # store its argument (or anything else bogus) as a target.
    # Re-verify the stored target instead.
    stored=""
    if [ -f "$SPOOL/.connected" ] && [ ! -L "$SPOOL/.connected" ]; then
      IFS= read -r stored < "$SPOOL/.connected" || stored=""
    fi
    [ -n "$stored" ] && verify_connected_target "$stored"
    ;;
  disconnect)
    # Normalize like connect (missing port -> :5555) on both
    # sides, so `disconnect 127.0.0.1`, `disconnect [::1]` and
    # `disconnect phone.local` clear a .connected stored as
    # 127.0.0.1:5555 / [::1]:5555 / phone.local:5555. No target
    # disconnects everything; a different or bogus target keeps
    # the stored flag.
    stored=""
    if [ -f "$SPOOL/.connected" ] && [ ! -L "$SPOOL/.connected" ]; then
      IFS= read -r stored < "$SPOOL/.connected" || stored=""
    fi
    if [ -z "$sub_target" ] || [ -z "$stored" ]; then
      rm -f "$SPOOL/.connected"
    else
      normalized_disconnect="$(normalize_target_shell disconnect \
        "$sub_target")"
      normalized_stored="$(normalize_target_shell disconnect \
        "$stored")"
      if { [ -n "$normalized_disconnect" ] && \
           [ "$normalized_disconnect" = "$normalized_stored" ]; } || \
         [ "$sub_target" = "$stored" ]; then
        rm -f "$SPOOL/.connected"
      fi
    fi
    ;;
  kill-server)
    rm -f "$SPOOL/.connected"
    ;;
  *)
    # Any other command through the wrapper verifies its target
    # (-s/--serial, else the stored .connected target) is ADB state
    # "device" and recreates .connected even when the flag was
    # absent -- e.g. ADB reconnected while the reconnection block
    # is still on. A definitive non-device answer removes the flag
    # so presence is not claimed.
    verify_target="$serial_target"
    if [ -z "$verify_target" ] && [ -f "$SPOOL/.connected" ] && \
       [ ! -L "$SPOOL/.connected" ]; then
      IFS= read -r verify_target < "$SPOOL/.connected" || verify_target=""
    fi
    [ -n "$verify_target" ] && verify_connected_target "$verify_target"
    ;;
esac

if [ "$SEND_AVAILABLE" = 1 ]; then
  emit_event "$end_type" "$rc" "$@"
  log_event end "$rc" "$@"
fi

case "$capture_dir" in
  "$SPOOL"/.capture.*)
    [ -d "$capture_dir" ] && [ ! -L "$capture_dir" ] && rm -rf "$capture_dir" ;;
esac

exit "$rc"
