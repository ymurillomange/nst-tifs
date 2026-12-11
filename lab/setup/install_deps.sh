#!/bin/bash
# Install controlled-lab dependencies inside the Docker build environment.
# Installs TLS servers/proxies, OpenJDK, Go, Node.js, Rust, Google Chrome, and Python Selenium/psutil.
#
# Optional env vars:
#   NODE_V  Node.js version to install (default: 22.22.0)
#   GO_V    Go toolchain version (default: 1.24.7)
set -euo pipefail
NODE_V=${NODE_V:-22.22.0}
GO_V=${GO_V:-1.24.7}
export DEBIAN_FRONTEND=noninteractive

apt-get update
apt-get install -y --no-install-recommends \
  nginx apache2 haproxy lighttpd lighttpd-mod-openssl gnutls-bin openssl libssl-dev openjdk-21-jdk-headless \
  tcpdump tshark iproute2 python3 python3-pip build-essential cmake ninja-build git curl ca-certificates xz-utils \
  pkg-config clang libclang-dev perl

# Install Node.js, Go, and Rust toolchains used by lab TLS servers and proxies
if ! node -v 2>/dev/null | grep -q "v${NODE_V}"; then
    curl -fsSL "https://nodejs.org/dist/v${NODE_V}/node-v${NODE_V}-linux-x64.tar.xz" | tar -xJ -C /usr/local --strip-components=1
fi
if ! /usr/local/go/bin/go version 2>/dev/null | grep -q "go${GO_V}"; then
    rm -rf /usr/local/go
    curl -fsSL "https://go.dev/dl/go${GO_V}.linux-amd64.tar.gz" | tar -xz -C /usr/local
fi
ln -sf /usr/local/go/bin/go /usr/local/bin/go
if ! command -v cargo >/dev/null; then
    export RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo
    curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --no-modify-path
    ln -sf /usr/local/cargo/bin/* /usr/local/bin/
fi

# Install Google Chrome, Python deps (Selenium, psutil, plus Jinja2/jsonschema for Mbed TLS codegen),
# and pre-cache matching chromedriver via Selenium Manager so offline/isolated runs work immediately.
if ! command -v google-chrome >/dev/null; then
    curl -fsSLo /tmp/chrome.deb "https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb"
    apt-get install -y /tmp/chrome.deb
    rm -f /tmp/chrome.deb
fi
pip3 install --break-system-packages --no-cache-dir selenium psutil jinja2 jsonschema
python3 -c "from selenium.webdriver.common.selenium_manager import SeleniumManager; SeleniumManager().binary_paths(['--browser', 'chrome'])" >/dev/null
echo "dependencies installed"
