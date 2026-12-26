#!/usr/bin/env bash
# Install the domain-probe reporter node on a Linux VPS (Debian/Ubuntu).
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/plartworker/domain-probe-monitoring/main/install-reporter.sh | sudo bash
#
# The script asks for the node ID and the one-time token issued in the
# probe page's Nodes panel, then installs Node.js if needed, clones
# this repository to /opt/domain-probe-monitoring, writes the token to
# /etc/probe-reporter.env (mode 600), and starts a systemd service.
# Re-running it updates the code and restarts the service.
set -euo pipefail

REPO_URL="https://github.com/plartworker/domain-probe-monitoring.git"
INSTALL_DIR="/opt/domain-probe-monitoring"
ENV_FILE="/etc/probe-reporter.env"
UNIT_FILE="/etc/systemd/system/probe-reporter.service"
DEFAULT_REPORT_URL="https://origin-est.tst.loc.cc"

if [ "$(id -u)" -ne 0 ]; then
  echo "请用 sudo 运行：curl -fsSL <本脚本地址> | sudo bash" >&2
  exit 1
fi

# Read answers from the terminal even when the script arrives via pipe.
# (Per-read redirect only: a global exec < /dev/tty would cut bash off
# from the piped script itself and hang waiting for terminal input.)
read -r -p "节点 ID（例如 东京）: " NODE_ID < /dev/tty
if [ -z "${NODE_ID}" ]; then
  echo "节点 ID 不能为空" >&2
  exit 1
fi
read -r -s -p "节点令牌（探针页面「节点」面板签发，只显示一次）: " NODE_TOKEN < /dev/tty
echo
if [ -z "${NODE_TOKEN}" ]; then
  echo "令牌不能为空" >&2
  exit 1
fi
read -r -p "上报地址 [${DEFAULT_REPORT_URL}]: " REPORT_URL < /dev/tty
REPORT_URL="${REPORT_URL:-$DEFAULT_REPORT_URL}"

if ! command -v node >/dev/null 2>&1 || ! command -v git >/dev/null 2>&1; then
  echo "安装 nodejs 与 git…"
  apt-get update </dev/null
  apt-get install -y nodejs git </dev/null
fi
NODE_BIN="$(command -v node)"
echo "Node: ${NODE_BIN} ($(node -v))"

if [ -d "${INSTALL_DIR}/.git" ]; then
  git -C "${INSTALL_DIR}" pull --ff-only </dev/null
else
  git clone "${REPO_URL}" "${INSTALL_DIR}" </dev/null
fi

umask 077
cat > "${ENV_FILE}" <<EOF
REPORT_MODE=1
REPORT_URL=${REPORT_URL}
NODE_ID=${NODE_ID}
NODE_TOKEN=${NODE_TOKEN}
REPORT_INTERVAL_MS=60000
EOF
chmod 600 "${ENV_FILE}"

cat > "${UNIT_FILE}" <<EOF
[Unit]
Description=Domain probe reporter (${NODE_ID})
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=${ENV_FILE}
ExecStart=${NODE_BIN} ${INSTALL_DIR}/server.js
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now probe-reporter
sleep 2
systemctl --no-pager --lines=5 status probe-reporter || true
journalctl -u probe-reporter -n 10 --no-pager || true
echo
echo "完成。节点「${NODE_ID}」应在一分钟内出现在探针页面的节点列表里。"
echo "更新代码：重新运行本脚本，或 git -C ${INSTALL_DIR} pull && systemctl restart probe-reporter"
