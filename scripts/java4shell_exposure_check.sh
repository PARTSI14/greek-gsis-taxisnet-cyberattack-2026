#!/usr/bin/env bash
# java4shell_exposure_check.sh - read-only Java4Shell (CVE-2026-114938) exposure check for Linux.
#
# Checks:
#   1. CPU: x86-64 with avx512f, avx512bw, avx512vbmi and bmi2 (needed for the vulnerable code path)
#   2. Running JVMs: version, and whether -XX:-UseBASE64Intrinsics or -XX:UseAVX<=2 is in effect
#      (command line or JAVA_TOOL_OPTIONS / JDK_JAVA_OPTIONS / _JAVA_OPTIONS / JAVA_OPTS_APPEND)
#   3. JVM crash files (hs_err_pid*.log) in the last N days
#
# Changes nothing. Exit code: 0 = no exposure found, 1 = exposure or findings, 2 = usage error.
#
# Usage: sudo ./java4shell_exposure_check.sh [--root DIR] [--days N] [--search "dir1 dir2"]
#   --root    alternate filesystem root (mounted image or test fixture); skips live-process checks
#             unless DIR/proc exists
#   --days    crash-file lookback (default 30)
#   --search  directories to search for hs_err files, relative to root (default: "opt srv var tmp home u01")
set -u

ROOT="/"
DAYS=30
SEARCH="opt srv var tmp home u01"
while [ $# -gt 0 ]; do
  case "$1" in
    --root) ROOT="${2:?}"; shift 2 ;;
    --days) DAYS="${2:?}"; shift 2 ;;
    --search) SEARCH="${2:?}"; shift 2 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
ROOT="${ROOT%/}"
FINDINGS=0
flag() { echo "[!] $*"; FINDINGS=$((FINDINGS + 1)); }
info() { echo "[i] $*"; }

echo "== Java4Shell (CVE-2026-114938) exposure check =="

# Fixed builds per line (upstream numbering). Vendor numbering may differ: check vendor advisories.
fixed_for_major() {
  case "$1" in
    17) echo "17.0.21.1" ;;
    21) echo "21.0.13.1" ;;
    25) echo "25.0.5.1" ;;
    27) echo "27.0.1.1" ;;
    *) echo "" ;;
  esac
}

# version_lt A B -> true if A < B (dotted numeric)
version_lt() {
  [ "$1" = "$2" ] && return 1
  [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)" = "$1" ]
}

# classify VERSION -> prints status word
classify_version() {
  local v="$1" major fixed
  major="${v%%.*}"
  case "$major" in
    8|11) echo "not-affected"; return ;;
    18|19|20|22|23|24|26) echo "unsupported-affected"; return ;;
  esac
  fixed="$(fixed_for_major "$major")"
  if [ -z "$fixed" ]; then echo "unknown"; return; fi
  if [ "$major" = "17" ] && version_lt "$v" "17.0.6"; then echo "not-affected"; return; fi
  if version_lt "$v" "$fixed"; then echo "vulnerable"; else echo "fixed"; fi
}

# --- 1. CPU ---------------------------------------------------------------
CPU_EXPOSED=unknown
CPUINFO="$ROOT/proc/cpuinfo"
[ "$ROOT" = "" ] && CPUINFO="/proc/cpuinfo"
if [ -r "$CPUINFO" ]; then
  FLAGS="$(grep -m1 -E '^(flags|Features)' "$CPUINFO" || true)"
  missing=""
  for f in avx512f avx512bw avx512vbmi bmi2; do
    echo "$FLAGS" | grep -qw "$f" || missing="$missing $f"
  done
  if [ -z "$missing" ]; then
    CPU_EXPOSED=yes
    info "CPU has avx512f avx512bw avx512vbmi bmi2: vulnerable code path is available"
  else
    CPU_EXPOSED=no
    info "CPU lacks:$missing -> vulnerable intrinsic not used on this host (still patch: VMs can migrate)"
  fi
else
  info "cannot read cpuinfo; assuming exposed"
  CPU_EXPOSED=yes
fi

# --- 2. Running JVMs ------------------------------------------------------
PROC="$ROOT/proc"
[ "$ROOT" = "" ] && PROC="/proc"
JVMS=0
if [ -d "$PROC" ]; then
  for d in "$PROC"/[0-9]*; do
    [ -r "$d/cmdline" ] || continue
    cmd="$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null)"
    exe="${cmd%% *}"
    case "$(basename -- "$exe" 2>/dev/null)" in java) ;; *) continue ;; esac
    JVMS=$((JVMS + 1))
    pid="$(basename "$d")"
    envs=""
    [ -r "$d/environ" ] && envs="$(tr '\0' '\n' < "$d/environ" 2>/dev/null | grep -E '^(JAVA_TOOL_OPTIONS|JDK_JAVA_OPTIONS|_JAVA_OPTIONS|JAVA_OPTS_APPEND)=' || true)"
    all="$cmd $envs"
    mitigated=no
    echo "$all" | grep -q -- '-XX:-UseBASE64Intrinsics' && mitigated=yes
    echo "$all" | grep -Eq -- '-XX:UseAVX=[0-2]([^0-9]|$)' && mitigated=yes

    # Version: from a release file next to the binary if present, else from `java -version` (live only)
    ver=""
    jhome="$(dirname -- "$(dirname -- "$exe")")"
    if [ -r "$ROOT$jhome/release" ]; then
      ver="$(sed -n 's/^JAVA_VERSION="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$ROOT$jhome/release" | head -n1)"
    elif [ "$ROOT" = "" ] && [ -x "$exe" ]; then
      ver="$("$exe" -version 2>&1 | sed -n 's/.*version "\([^"]*\)".*/\1/p' | head -n1)"
    fi
    ver="${ver%%[-+_]*}"
    status="unknown"
    [ -n "$ver" ] && status="$(classify_version "$ver")"

    line="pid=$pid java=$exe version=${ver:-?} status=$status workaround=$mitigated"
    case "$status" in
      vulnerable|unsupported-affected)
        if [ "$mitigated" = yes ] || [ "$CPU_EXPOSED" = no ]; then
          info "$line (mitigated)"
        else
          flag "EXPOSED JVM: $line"
        fi ;;
      unknown) info "$line (check manually: jcmd $pid VM.flags -all | grep UseBASE64Intrinsics)" ;;
      *) info "$line" ;;
    esac
  done
fi
[ "$JVMS" -eq 0 ] && info "no running JVMs found"

# --- 3. Crash files -------------------------------------------------------
for s in $SEARCH; do
  base="$ROOT/$s"
  [ -d "$base" ] || continue
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    if grep -qiE 'base64|StubRoutines' "$f" 2>/dev/null; then
      flag "JVM crash in Base64/stub code: ${f#"$ROOT"}"
    else
      flag "JVM crash file: ${f#"$ROOT"}"
    fi
  done < <(find "$base" -xdev -type f -name 'hs_err_pid*.log' -mtime "-$DAYS" 2>/dev/null)
done

echo "== Findings flagged: $FINDINGS =="
[ "$FINDINGS" -eq 0 ] && exit 0 || exit 1
