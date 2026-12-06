#!/usr/bin/env bash
# Daily cold backup from production single-source-of-truth (https://content.orbitlogic.dev)
# to Mac local directory: /Users/Zhuanz/Documents/daima/content-engine/backups/prod_latest/
set -euo pipefail

REMOTE_HOST="ubuntu@13.212.12.46"
BACKUP_ROOT="/Users/Zhuanz/Documents/daima/content-engine/backups"
LATEST_DIR="$BACKUP_ROOT/prod_latest"
SNAP_DIR="$BACKUP_ROOT/db_snapshots"
TODAY="$(date +%Y-%m-%d)"

mkdir -p "$LATEST_DIR/articles" "$LATEST_DIR/images" "$SNAP_DIR"

# 1. Create a consistent SQLite hot backup snapshot inside the container
ssh -o BatchMode=yes -o ConnectTimeout=10 "$REMOTE_HOST" 'set -e
sudo docker exec ai-radar python3 -c "
import sqlite3
src = sqlite3.connect(\"/data/content-data/workflow.db\")
dst = sqlite3.connect(\"/tmp/workflow_backup.db\")
src.backup(dst)
dst.close()
src.close()
"
sudo docker cp ai-radar:/tmp/workflow_backup.db /tmp/ai_radar_workflow_backup.db
sudo docker cp ai-radar:/data/content-data/articles /tmp/ai_radar_articles_bak
sudo docker cp ai-radar:/data/content-data/images /tmp/ai_radar_images_bak
sudo chown -R ubuntu:ubuntu /tmp/ai_radar_workflow_backup.db /tmp/ai_radar_articles_bak /tmp/ai_radar_images_bak
'

# 2. Sync safely to Mac local backup folder
scp -q "$REMOTE_HOST:/tmp/ai_radar_workflow_backup.db" "$LATEST_DIR/workflow.db"
cp "$LATEST_DIR/workflow.db" "$SNAP_DIR/workflow_${TODAY}.db"
rsync -az --delete "$REMOTE_HOST:/tmp/ai_radar_articles_bak/" "$LATEST_DIR/articles/"
rsync -az --delete "$REMOTE_HOST:/tmp/ai_radar_images_bak/" "$LATEST_DIR/images/"

# 3. Clean up remote temp copies & prune snapshots older than 14 days
ssh -o BatchMode=yes "$REMOTE_HOST" 'rm -rf /tmp/ai_radar_workflow_backup.db /tmp/ai_radar_articles_bak /tmp/ai_radar_images_bak'
find "$SNAP_DIR" -name "workflow_*.db" -mtime +14 -delete 2>/dev/null || true

echo "[$(date '+%Y-%m-%d %H:%M:%S')] Backup OK -> $LATEST_DIR (articles: $(ls -1 "$LATEST_DIR/articles" | wc -l | tr -d ' '), images: $(ls -1 "$LATEST_DIR/images" | wc -l | tr -d ' '))"
