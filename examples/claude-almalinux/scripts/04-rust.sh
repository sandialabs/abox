#!/bin/bash
# Install Rust via rustup (as $ABOX_USER). EL9 has no rustup package, so run
# rustup-init directly rather than piping the rustup.rs script into a shell.
# The .sha256 comes from the same host, so it only catches a corrupted download.
set -e

sudo -iu "$ABOX_USER" bash -eo pipefail <<'EOF'
url=https://static.rust-lang.org/rustup/dist/$(uname -m)-unknown-linux-gnu/rustup-init
dir=$(mktemp -d)
curl -fsSLo "$dir/rustup-init" "$url"
echo "$(curl -fsSL "$url.sha256" | cut -d" " -f1)  $dir/rustup-init" | sha256sum -c -
chmod +x "$dir/rustup-init"
"$dir/rustup-init" -y
rm -rf "$dir"
EOF
