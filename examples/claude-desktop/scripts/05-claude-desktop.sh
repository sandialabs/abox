#!/bin/bash
# Install Claude Desktop from the apt repository added by the overlay
set -e
export DEBIAN_FRONTEND=noninteractive

apt-get update
# Skip recommends: they pull in QEMU/OVMF for Cowork, which needs /dev/kvm
# (nested virtualization) and is not set up in this VM. Install the rest of
# the recommended packages explicitly.
apt-get install -y --no-install-recommends \
    claude-desktop \
    ca-certificates \
    gnome-keyring \
    libasound2t64 \
    libayatana-appindicator3-1 \
    bubblewrap \
    socat \
    openssh-client
