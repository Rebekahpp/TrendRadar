#!/usr/bin/env bash
# 一键构建并部署最新 Dashboard + content-engine 到 Lightsail 生产环境 (content.orbitlogic.dev)
# 不依赖 GitHub Actions runner 队列；直接同步代码、复用宿主机 Docker 层缓存构建并热切换。
set -euo pipefail

TAG="${1:-stage2.$(date +%Y%m%d%H%M)}"
SSH_KEY="${LIGHTSAIL_SSH_KEY:-$HOME/.ssh/LightsailDefaultKey-ap-southeast-1.pem}"
HOST="${LIGHTSAIL_HOST:-ubuntu@13.212.12.46}"
SSH_CMD="ssh -i $SSH_KEY -o ConnectTimeout=10 -o BatchMode=yes"

TR_ROOT="/Users/Zhuanz/Documents/daima/TrendRadar"
CE_ROOT="/Users/Zhuanz/Documents/daima/content-engine"
BUILD_DIR="/opt/ai-radar/build-${TAG}"

echo "==> [1/4] Preparing remote build dir ${BUILD_DIR} on ${HOST}"
ssh -i "$SSH_KEY" -o ConnectTimeout=10 -o BatchMode=yes "$HOST" "
set -e
sudo rm -rf '${BUILD_DIR}'
sudo mkdir -p '${BUILD_DIR}/content-engine' '${BUILD_DIR}/dashboard'
sudo chown -R ubuntu:ubuntu '${BUILD_DIR}'
cp /opt/ai-radar/build-stage2.17/Dockerfile.dashboard '${BUILD_DIR}/Dockerfile.dashboard'
"

echo "==> [2/4] Syncing dashboard & content-engine code"
rsync -az --delete --exclude '__pycache__' --exclude '*.pyc' -e "$SSH_CMD" \
  "${TR_ROOT}/dashboard/" "${HOST}:${BUILD_DIR}/dashboard/"
for mod in article brain core config; do
  rsync -az --delete --exclude '__pycache__' --exclude '*.pyc' -e "$SSH_CMD" \
    "${CE_ROOT}/${mod}/" "${HOST}:${BUILD_DIR}/content-engine/${mod}/"
done
scp -i "$SSH_KEY" -o ConnectTimeout=10 -o BatchMode=yes \
  "${CE_ROOT}/config.example.yaml" "${HOST}:${BUILD_DIR}/content-engine/config.example.yaml"

# Ensure remote Dockerfile copies content-engine/config/ (for framework_library.json)
ssh -i "$SSH_KEY" -o ConnectTimeout=10 -o BatchMode=yes "$HOST" "
if ! grep -q 'content-engine/config/' '${BUILD_DIR}/Dockerfile.dashboard'; then
  sed -i 's|COPY content-engine/core/ ./content-engine/core/|COPY content-engine/core/ ./content-engine/core/\nCOPY content-engine/config/ ./content-engine/config/|' '${BUILD_DIR}/Dockerfile.dashboard'
fi
"

echo "==> [3/4] Building ai-radar:${TAG} and recreating container"
ssh -i "$SSH_KEY" -o ConnectTimeout=10 -o BatchMode=yes "$HOST" "
set -e
cd '${BUILD_DIR}'
sudo docker build -t 'ai-radar:${TAG}' -f Dockerfile.dashboard .
sudo sed -i -E 's|image: .*|image: ai-radar:${TAG}|' /opt/ai-radar/docker-compose.yml
cd /opt/ai-radar
sudo docker compose up -d --force-recreate
sleep 5
sudo docker ps --filter name=ai-radar --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}'
"

echo "==> [4/4] Verifying https://content.orbitlogic.dev/healthz"
curl -fsS https://content.orbitlogic.dev/healthz && echo ""
