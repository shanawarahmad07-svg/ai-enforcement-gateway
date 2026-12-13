#!/usr/bin/env bash
#
# Syncs the audit-export spool to an object-lock bucket so the archive is
# genuinely immutable rather than merely "append-only on disk".
#
#   sudo -u aeg infra/r2-sync.sh            # upload new batches
#   sudo -u aeg infra/r2-sync.sh --verify   # prove deletion is refused
#
# Requires an rclone remote (type s3, provider Cloudflare) and a bucket created
# with object lock ENABLED (the setting cannot be added later).
#
# R2_REMOTE=aeg-r2 R2_BUCKET=aeg-audit R2_LOCK_DAYS=30 infra/r2-sync.sh
#
# The COMPLIANCE mode cannot be removed by anyone, including the account owner,
# until the retain-until date. GOVERNANCE mode can be bypassed with a permission
# some credentials hold, so this uses COMPLIANCE.

set -Eeuo pipefail

: "${R2_REMOTE:?set R2_REMOTE to an rclone remote name}"
: "${R2_BUCKET:?set R2_BUCKET}"
LOCK_DAYS="${R2_LOCK_DAYS:-30}"
SOURCE="${AUDIT_STORE_DIR:-/opt/aeg/audit-inbox}"
DEST="$R2_REMOTE:$R2_BUCKET/audit"
RETAIN_UNTIL="$(date -u -d "+$LOCK_DAYS days" +%Y-%m-%dT%H:%M:%SZ)"
FLAGS=(
  --immutable
  --checksum
  --header-upload "x-amz-object-lock-mode: COMPLIANCE"
  --header-upload "x-amz-object-lock-retain-until-date: $RETAIN_UNTIL"
)

if [ ! -d "$SOURCE" ]; then
  echo "no audit spool at $SOURCE" >&2
  exit 1
fi

echo "uploading $SOURCE -> $DEST (COMPLIANCE until $RETAIN_UNTIL)"
rclone copy "$SOURCE" "$DEST" "${FLAGS[@]}"

if [ "${1:-}" = "--verify" ]; then
  probe="$(find "$SOURCE" -type f -name '*.ndjson' -print -quit)"
  if [ -z "$probe" ]; then
    echo "no batch uploaded yet; ingest one first" >&2
    exit 1
  fi
  relative="${probe#"$SOURCE"/}"
  target="$DEST/$relative"
  echo "probing object lock on $target"
  if rclone deletefile "$target" 2>/dev/null; then
    echo "FAIL: the object was deletable; the bucket is not object-locked" >&2
    exit 1
  fi
  # A refused delete could also be a transient/auth error. Confirm the object is
  # still there before claiming the lock worked.
  remaining="$(rclone lsf "$target" 2>/dev/null || true)"
  if [ -z "$remaining" ]; then
    echo "FAIL: the delete failed but the object is not present; inspect manually" >&2
    exit 1
  fi
  echo "PASS: deletion was refused and the object is still present"
fi

echo "done"
