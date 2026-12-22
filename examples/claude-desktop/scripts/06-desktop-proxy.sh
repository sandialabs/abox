#!/bin/bash
# Point desktop apps (browsers, Electron apps) at the abox proxy and trust its CA.
#
# The VM can only reach the network through the abox HTTP proxy. Shells pick
# it up from /etc/environment and /etc/profile.d, but Chromium-based apps
# (browsers, Electron apps such as Claude Desktop) in a GNOME session take
# their proxy from GNOME's settings and their trusted CAs from NSS, which
# ignores /etc/ssl/certs.
set -e
export DEBIAN_FRONTEND=noninteractive

PROXY_URL=$(sed -n 's/^HTTPS_PROXY=//p' /etc/environment | tail -n 1)
if [ -z "$PROXY_URL" ]; then
    echo "No HTTPS_PROXY in /etc/environment; skipping desktop proxy setup" >&2
    exit 0
fi
HOSTPORT=${PROXY_URL#*://}
HOSTPORT=${HOSTPORT%/}
PROXY_HOST=${HOSTPORT%:*}
PROXY_PORT=${HOSTPORT##*:}

# GNOME system proxy, as a system-wide dconf default
mkdir -p /etc/dconf/profile /etc/dconf/db/local.d
if [ ! -f /etc/dconf/profile/user ]; then
    printf 'user-db:user\nsystem-db:local\n' > /etc/dconf/profile/user
elif ! grep -qx 'system-db:local' /etc/dconf/profile/user; then
    echo 'system-db:local' >> /etc/dconf/profile/user
fi
cat > /etc/dconf/db/local.d/00-abox-proxy << EOF
[system/proxy]
mode='manual'
ignore-hosts=['localhost', '127.0.0.0/8', '::1', '${PROXY_HOST}']

[system/proxy/http]
host='${PROXY_HOST}'
port=${PROXY_PORT}

[system/proxy/https]
host='${PROXY_HOST}'
port=${PROXY_PORT}
EOF
dconf update

# Trust the abox MITM CA (present unless http.mitm is false)
CA_CERT=/usr/local/share/ca-certificates/abox-proxy-ca.crt
if [ -f "$CA_CERT" ]; then
    # Chromium/Electron trust NSS, not /etc/ssl/certs. Swap NSS's built-in
    # root module for p11-kit's, which serves the system store (as Fedora
    # does), so the CA update-ca-certificates installed is trusted by all users.
    apt-get install -y p11-kit-modules
    ARCH=$(dpkg --print-architecture)
    CKBI=$(dpkg -L "libnss3:$ARCH" | grep '/libnssckbi\.so$')
    TRUST=$(dpkg -L "p11-kit-modules:$ARCH" | grep '/pkcs11/p11-kit-trust\.so$')
    # Check both before touching anything, so a miss can't leave NSS without roots
    [ "$(echo "$CKBI" | wc -l)" = 1 ] && [ -f "$TRUST" ]
    dpkg-divert --add --rename --divert "$CKBI.nss" "$CKBI"
    ln -sfn "$TRUST" "$CKBI"
    # Node.js started from the GUI session (e.g. Claude Desktop's bundled
    # Claude Code), which reads /etc/environment but not /etc/profile.d
    if ! grep -q '^NODE_EXTRA_CA_CERTS=' /etc/environment; then
        echo "NODE_EXTRA_CA_CERTS=$CA_CERT" >> /etc/environment
    fi
fi
