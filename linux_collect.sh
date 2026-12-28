#!/usr/bin/env bash
# linux_collect.sh - Mode B: read-only collection from a powered-off Windows disk.
# Run from the Linux live session (Ventoy USB) as root:
#   sudo bash linux_collect.sh CASE_ID [/dev/sdXN]
# Output: Case_<ID>/ next to this script (same layout as Mode A), then detection + report.
#
# Testing/advanced: set DFIR_SOURCE_DIR=/path/to/already-mounted/windows/root to skip
# mounting and copy from that folder instead.
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CASE_ID_RAW="${1:-}"
PART="${2:-}"
MNT="/mnt/target"

die() { echo "ERROR: $*" >&2; exit 1; }

[[ -n "$CASE_ID_RAW" ]] || die "Usage: sudo bash linux_collect.sh CASE_ID [/dev/sdXN]"

# Sanitize case ID the same way collect.py does (letters, digits, . _ -).
CASE_ID="$(printf '%s' "$CASE_ID_RAW" | sed -E 's/[^A-Za-z0-9._-]+/_/g; s/^[._-]+//; s/[._-]+$//')"
[[ -n "$CASE_ID" ]] || die "Case ID must contain letters or digits."

if [[ -z "${DFIR_SOURCE_DIR:-}" && "$(id -u)" -ne 0 ]]; then
  die "Run as root: sudo bash linux_collect.sh $CASE_ID_RAW"
fi

# --- Case folder (same layout as Mode A; unique name if it already exists) ---
OUT_BASE="${DFIR_OUT:-$SCRIPT_DIR}"
CASE_DIR="$OUT_BASE/Case_$CASE_ID"
[[ -e "$CASE_DIR" ]] && CASE_DIR="$OUT_BASE/Case_${CASE_ID}_$(date +%Y%m%d_%H%M%S)"
for d in memory artifacts volatile findings report logs; do
  mkdir -p "$CASE_DIR/$d" || die "Cannot write to $OUT_BASE (is the USB mounted read-only?)"
done
LOG="$CASE_DIR/logs/linux_collect.log"
log() { echo "$(date -u +%FT%TZ) | $*" | tee -a "$LOG"; }

PY_BIN="python3"
if [[ -x "$SCRIPT_DIR/.venv/Scripts/python.exe" ]]; then
  PY_BIN="$SCRIPT_DIR/.venv/Scripts/python.exe"
elif [[ -x "$SCRIPT_DIR/.venv/bin/python3" ]]; then
  PY_BIN="$SCRIPT_DIR/.venv/bin/python3"
fi

custody() { # step status detail
  (cd "$SCRIPT_DIR" && "$PY_BIN" -c \
    "import sys; from modules.custody import log_step; log_step(sys.argv[1],sys.argv[2],'linux_collect',sys.argv[3],sys.argv[4])" \
    "$CASE_DIR" "$1" "$2" "$3") 2>>"$LOG" || log "WARNING: custody log_step failed for $1"
}

log "Case $CASE_ID started (Mode B). Output: $CASE_DIR"

# --- 1. Locate and mount the Windows partition READ-ONLY ---
MOUNTED_BY_US=0
if [[ -n "${DFIR_SOURCE_DIR:-}" ]]; then
  SRC="$DFIR_SOURCE_DIR"
  log "Using pre-mounted source: $SRC"
else
  mkdir -p "$MNT"
  if [[ -z "$PART" ]]; then
    log "Searching for a Windows partition (NTFS with Windows/System32)..."
    while read -r dev fstype; do
      [[ "$fstype" == "BitLocker" ]] && { log "WARNING: $dev is BitLocker-encrypted (recovery key needed)."; BITLOCKER_SEEN="$dev"; continue; }
      [[ "$fstype" == "ntfs" ]] || continue
      # Skip anything already mounted (e.g. this USB) so we never set it read-only or re-mount it.
      findmnt -rn -S "$dev" >/dev/null 2>&1 && continue
      blockdev --setro "$dev" 2>/dev/null
      if mount -t ntfs-3g -o ro,norecover "$dev" "$MNT" 2>/dev/null; then
        if [[ -d "$MNT/Windows/System32" ]] || find "$MNT" -maxdepth 1 -iname windows | grep -q .; then
          PART="$dev"; MOUNTED_BY_US=1; break
        fi
        umount "$MNT"
      fi
    done < <(lsblk -prno NAME,FSTYPE)
    if [[ -z "$PART" ]]; then
      if [[ -n "${BITLOCKER_SEEN:-}" ]]; then
        custody "phase_1_identify" "error" "BitLocker volume $BITLOCKER_SEEN - recovery key required"
        die "Only a BitLocker-encrypted volume ($BITLOCKER_SEEN) was found. Provide the recovery key (see docs/USER_GUIDE.md)."
      fi
      custody "phase_1_identify" "error" "No Windows partition found"
      die "No Windows partition found. Check 'lsblk' and pass the partition: sudo bash linux_collect.sh $CASE_ID /dev/sdXN"
    fi
  else
    [[ -b "$PART" ]] || die "$PART is not a block device."
    fstype="$(lsblk -no FSTYPE "$PART" | head -n1)"
    [[ "$fstype" == "BitLocker" ]] && { custody "phase_1_identify" "error" "BitLocker volume $PART"; die "$PART is BitLocker-encrypted; recovery key required."; }
    blockdev --setro "$PART" 2>/dev/null
    mount -t ntfs-3g -o ro,norecover "$PART" "$MNT" || die "Read-only mount of $PART failed (hibernated/dirty volume? see docs/TOOL_NOTES.md)."
    MOUNTED_BY_US=1
  fi
  SRC="$MNT"
  # Prove the mount is read-only before copying anything.
  if ! findmnt -no OPTIONS "$MNT" | tr ',' '\n' | grep -qx ro; then
    umount "$MNT" 2>/dev/null
    die "Mount is not read-only. Aborting to protect the evidence disk."
  fi
  log "Mounted $PART read-only at $MNT"
  custody "phase_1_identify" "ok" "Mounted $PART read-only"
fi

# --- 2. Copy evidence into artifacts/ using the KAPE-style layout (artifacts/C/...) ---
A="$CASE_DIR/artifacts/C"
copied=0

find_ci() { find "$1" -maxdepth "${3:-1}" -iname "$2" 2>/dev/null; } # dir, name, [depth]

copy_file() { # source file, dest dir
  mkdir -p "$2" && cp -p -- "$1" "$2/" 2>>"$LOG" && { copied=$((copied+1)); log "copied: $1"; } \
    || log "WARNING: could not copy $1"
}

WIN="$(find_ci "$SRC" Windows | head -n1)"
[[ -n "$WIN" ]] || die "No Windows folder found in $SRC."
SYS32="$(find_ci "$WIN" System32 | head -n1)"

# Event logs (Windows Logs + Applications and Services Logs)
LOGS="$(find_ci "$SYS32" winevt | head -n1)"
[[ -n "$LOGS" ]] && LOGS="$(find_ci "$LOGS" Logs | head -n1)"
if [[ -n "$LOGS" ]]; then
  while IFS= read -r f; do copy_file "$f" "$A/Windows/System32/winevt/Logs"; done < <(find_ci "$LOGS" '*.evtx' 3)
else
  log "WARNING: event log folder not found"
fi

# Scheduled tasks XMLs + Prefetch (read-only copy for Mode B persistence/execution checks)
TASKS_DIR="$(find_ci "$SYS32" Tasks | head -n1)"
if [[ -n "$TASKS_DIR" ]]; then
  while IFS= read -r f; do
    rel_sub="${f#$TASKS_DIR/}"
    rel_dir="$(dirname "$rel_sub")"
    dest_t="$A/Windows/System32/Tasks"
    [[ "$rel_dir" != "." ]] && dest_t="$dest_t/$rel_dir"
    copy_file "$f" "$dest_t"
  done < <(find "$TASKS_DIR" -maxdepth 4 -type f 2>/dev/null)
fi

PF_DIR="$(find_ci "$WIN" Prefetch | head -n1)"
if [[ -n "$PF_DIR" ]]; then
  while IFS= read -r f; do copy_file "$f" "$A/Windows/Prefetch"; done < <(find_ci "$PF_DIR" '*.pf')
fi

# System registry hives (+ transaction logs so dirty hives can be recovered later)
CFG="$(find_ci "$SYS32" config | head -n1)"
if [[ -n "$CFG" ]]; then
  for h in SAM SYSTEM SOFTWARE SECURITY 'SAM.LOG*' 'SYSTEM.LOG*' 'SOFTWARE.LOG*' 'SECURITY.LOG*'; do
    while IFS= read -r f; do copy_file "$f" "$A/Windows/System32/config"; done < <(find_ci "$CFG" "$h")
  done
else
  log "WARNING: registry config folder not found"
fi

# User hives
USERS="$(find_ci "$SRC" Users | head -n1)"
if [[ -n "$USERS" ]]; then
  for u in "$USERS"/*/; do
    [[ -d "$u" ]] || continue
    uname="$(basename "$u")"
    while IFS= read -r f; do copy_file "$f" "$A/Users/$uname"; done < <(find_ci "$u" 'NTUSER.DAT*')
    ucl="$(find_ci "$u" AppData 1 | head -n1)"
    if [[ -n "$ucl" ]]; then
      cl="$(find "$ucl" -ipath '*/Local/Microsoft/Windows' -maxdepth 4 2>/dev/null | head -n1)"
      [[ -n "$cl" ]] && while IFS= read -r f; do copy_file "$f" "$A/Users/$uname/AppData/Local/Microsoft/Windows"; done < <(find_ci "$cl" 'UsrClass.dat*')
    fi
  done
fi

log "Copied $copied evidence file(s)."
custody "phase_4_artifacts" "ok" "Copied $copied file(s) read-only from offline disk"

# --- 3. Unmount, then run detection + hashing + report on the copy ---
if [[ "$MOUNTED_BY_US" -eq 1 ]]; then
  umount "$MNT" && log "Unmounted $MNT"
fi
[[ "$copied" -gt 0 ]] || die "Nothing was copied; stopping before analysis."

if command -v "$PY_BIN" >/dev/null 2>&1 && [[ -f "$SCRIPT_DIR/collect.py" ]]; then
  log "Running Mode B detection and report..."
  (cd "$SCRIPT_DIR" && "$PY_BIN" collect.py --mode-b --case-dir "$CASE_DIR") \
    || die "Mode B analysis failed. Install packages: pip install --no-index --find-links wheels -r requirements.txt"
else
  log "python3 or collect.py not found; copy done but analysis not run. Evidence is in $CASE_DIR"
fi

echo
echo "Finished. Open $CASE_DIR/report/report.html"