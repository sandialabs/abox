#!/bin/bash
# Install OpenCode (as $ABOX_USER)
set -e

sudo -iu "$ABOX_USER" bash -eo pipefail <<'EOF'
curl -fsSL https://opencode.ai/install | bash
EOF
