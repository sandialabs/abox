#!/bin/bash
# Install Rust via rustup (toolchain installed as $ABOX_USER)
set -e

if command -v apt-get &>/dev/null && apt-cache show rustup &>/dev/null; then
    # Debian/Ubuntu package rustup (Ubuntu 24.04+, Debian 13+)
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y rustup
    # The package has no profile script; put `cargo install` binaries on PATH
    echo 'export PATH="$HOME/.cargo/bin:$PATH"' > /etc/profile.d/cargo.sh
    sudo -iu "$ABOX_USER" rustup default stable
else
    # No rustup package (EL9, Ubuntu 22.04, Debian 12): run rustup-init
    # directly. The .sha256 comes from the same host, so it only catches a
    # corrupted download.
    sudo -iu "$ABOX_USER" bash -eo pipefail <<'EOF'
url=https://static.rust-lang.org/rustup/dist/$(uname -m)-unknown-linux-gnu/rustup-init
dir=$(mktemp -d)
curl -fsSLo "$dir/rustup-init" "$url"
echo "$(curl -fsSL "$url.sha256" | cut -d" " -f1)  $dir/rustup-init" | sha256sum -c -
chmod +x "$dir/rustup-init"
"$dir/rustup-init" -y
rm -rf "$dir"
EOF
fi
