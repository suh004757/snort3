#!/bin/bash
# Snort3 + Ops Layer - Unified Installer (Ubuntu LTS Golden Path)
set -e

echo "-------------------------------------------------------"
echo "  Snort3 + Ops Layer: Unified Installer"
echo "-------------------------------------------------------"

# 1. OS Check
if [ -f /etc/os-release ]; then
    . /etc/os-release
    if [ "$ID" != "ubuntu" ]; then
        echo "WARNING: This installer is optimized for Ubuntu LTS."
        echo "Current OS: $NAME ($VERSION_ID)"
    fi
else
    echo "ERROR: Cannot determine OS. This script requires a Linux distribution."
    exit 1
fi

# 2. Dependency Installation
echo "[1/4] Installing system dependencies..."
sudo apt-get update
sudo apt-get install -y \
    build-essential \
    cmake \
    git \
    libdaq-dev \
    libdnet-dev \
    flex \
    bison \
    libhwloc-dev \
    libluajit-5.1-dev \
    libssl-dev \
    libpcap-dev \
    libpcre3-dev \
    pkg-config \
    zlib1g-dev \
    liblzma-dev \
    python3 \
    python3-pip \
    nftables \
    curl

# 3. Snort3 Build & Install
echo "[2/4] Building Snort3 Core..."
# Assuming we are running from the root of the repo
REPO_ROOT=$(git rev-parse --show-toplevel 2>/dev/null || pwd)
cd "$REPO_ROOT"

if [ ! -f "configure_cmake.sh" ]; then
    echo "ERROR: Could not find Snort3 source code. Please run this script from the repo root."
    exit 1
fi

./configure_cmake.sh --prefix=/usr/local/snort
cd build
make -j$(nproc)
sudo make install

# 4. Agent Setup
echo "[3/4] Setting up Ops Agent..."
sudo pip3 install pyyaml

echo "[4/4] Configuration Guidance..."
echo "-------------------------------------------------------"
echo "SUCCESS: Snort3 Core and Ops Agent dependencies installed."
echo ""
echo "Next Steps:"
echo "1. Configure snort.lua to enable alert_json:"
echo "   alert_json = { file = true, fields = 'timestamp src_addr src_port dst_addr dst_port proto gid sid rev msg' }"
echo ""
echo "2. Run the Ops Agent (Dry-Run mode by default):"
echo "   python3 -m ops.agent.main --config ops/agent/config.yaml"
echo ""
echo "3. Initialize nftables table (as root):"
echo "   sudo nft add table inet snort3_ops"
echo "   sudo nft add set inet snort3_ops blocked_ips { type ipv4_addr; flags timeout; }"
echo "   sudo nft add chain inet snort3_ops input { type filter hook input priority 0; policy accept; }"
echo "   sudo nft add rule inet snort3_ops input ip saddr @blocked_ips drop"
echo "-------------------------------------------------------"
