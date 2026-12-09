#!/usr/bin/env bash
set -euo pipefail

# 在 arm64 测试主机上以完全隔离的 ohmynet-test 命名空间部署 ohmynet。
# 目标主机必须显式通过参数或环境变量 TARGET_HOST 传入，脚本不设默认值。

TARGET_HOST="${1:-${TARGET_HOST:-}}"
if [[ -z "${TARGET_HOST}" ]]; then
  echo "Usage: TARGET_HOST=<ssh-host> [OHMYNET_PORT=18787] $0" >&2
  echo "   or: $0 <ssh-host>" >&2
  exit 1
fi

OHMYNET_PORT="${OHMYNET_PORT:-18787}"
REMOTE_DIR="${REMOTE_DIR:-ohmynet-test}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

echo "==> Building linux/arm64 binary..."
make -C "${REPO_ROOT}" build-arm64

echo "==> Preparing remote directory ~/${REMOTE_DIR} on ${TARGET_HOST}..."
ssh "${TARGET_HOST}" "mkdir -p ~/${REMOTE_DIR}"

echo "==> Uploading arm64 binary and compose files..."
scp -C "${REPO_ROOT}/bin/ohmynet-linux-arm64" "${TARGET_HOST}:~/${REMOTE_DIR}/ohmynet"
scp "${SCRIPT_DIR}/Dockerfile.runtime" "${SCRIPT_DIR}/docker-compose.yml" "${TARGET_HOST}:~/${REMOTE_DIR}/"

echo "==> Starting isolated compose project ohmynet-test on 127.0.0.1:${OHMYNET_PORT}..."
ssh "${TARGET_HOST}" "cd ~/${REMOTE_DIR} && chmod +x ohmynet && OHMYNET_PORT=${OHMYNET_PORT} sudo -E docker compose -p ohmynet-test up -d --build"

echo "==> Verifying loopback health endpoint..."
ssh "${TARGET_HOST}" "for i in \$(seq 1 15); do if curl -fsS http://127.0.0.1:${OHMYNET_PORT}/api/health; then echo ''; exit 0; fi; sleep 1; done; exit 1"

echo ""
echo "Deployment ready. Access via SSH tunnel:"
echo "  ssh -N -L ${OHMYNET_PORT}:127.0.0.1:${OHMYNET_PORT} ${TARGET_HOST}"
echo "  http://127.0.0.1:${OHMYNET_PORT}"
echo "If uninitialized, read the one-time setup token with:"
echo "  ssh ${TARGET_HOST} 'sudo docker exec ohmynet-test-app cat /app/data/setup.token'"
