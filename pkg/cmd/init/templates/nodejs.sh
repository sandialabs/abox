#!/bin/bash
# Install Node.js 22.x LTS from NodeSource. The overlay holds NodeSource's
# signing keys plus its apt source and dnf repo; each distro reads only its own.
set -e

if command -v apt-get &>/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y nodejs
elif command -v dnf &>/dev/null; then
    dnf install -y nodejs
fi
