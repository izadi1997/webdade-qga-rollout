#!/bin/bash
# Fetches the rollout script and the BAT from this repo (pinned tag), checks their SHA-256 and starts the rollout
# on THIS Compute Resource. It powers every running Windows Server 2025 VM off and on again. Run as root.
#   WD_DOWNLOAD_ONLY=1  only download and verify      WD_DIR=/path  where to put the two files (default /root)
#   GH_TOKEN=...        needed while the repository is private
set -euo pipefail
REPO=izadi1997/webdade-qga-rollout
REF=v1.5.3
PY_SHA=b2adf636179b4b270a6cd36ff9f10f419252925e575050063aee762c329d7d69
BAT_SHA=07c844e711f56a7392fd7b41b6297f1d417d68f901c9c7df076386c244c418f3
DIR=${WD_DIR:-/root}
fetch() {
  if [ -n "${GH_TOKEN:-}" ]; then
    curl -fsSL -H "Authorization: Bearer $GH_TOKEN" -H "Accept: application/vnd.github.raw" \
      "https://api.github.com/repos/$REPO/contents/$1?ref=$REF" -o "$2"
  else
    curl -fsSL "https://raw.githubusercontent.com/$REPO/$REF/$1" -o "$2"
  fi
}
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
fetch webdade-qga-rollout.py "$DIR/webdade-qga-rollout.py"
fetch Webdade-Miner-Remediation.bat "$DIR/Webdade-Miner-Remediation.bat"
echo "$PY_SHA  $DIR/webdade-qga-rollout.py" | sha256sum -c -
echo "$BAT_SHA  $DIR/Webdade-Miner-Remediation.bat" | sha256sum -c -
[ -n "${WD_DOWNLOAD_ONLY:-}" ] && { echo "downloaded and verified only"; exit 0; }
if pgrep -f "webdade-qga-rollout.py" >/dev/null; then echo "a rollout is already running on this host"; exit 1; fi
LOG=$DIR/wd-rollout.log
setsid nohup python3 "$DIR/webdade-qga-rollout.py" "$DIR/Webdade-Miner-Remediation.bat" \
  --all-windows --power-cycle --concurrency 5 --batch-interval 300 --poll-timeout 1800 >> "$LOG" 2>&1 </dev/null &
echo "started in the background; log: $LOG  (Ctrl-C stops only this view, not the rollout)"
sleep 2
exec tail -n +1 -f "$LOG"
