#!/bin/bash
# Install Rust: rustup from Ubuntu's archive, then the stable toolchain (as $ABOX_USER)
set -e
export DEBIAN_FRONTEND=noninteractive

apt-get install -y rustup
# The rustup package has no profile script; put `cargo install` binaries on PATH
echo 'export PATH="$HOME/.cargo/bin:$PATH"' > /etc/profile.d/cargo.sh
sudo -iu "$ABOX_USER" rustup default stable
