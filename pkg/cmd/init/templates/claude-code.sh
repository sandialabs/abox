#!/bin/bash
# Install Claude Code native installer (as $ABOX_USER)
set -e

sudo -iu "$ABOX_USER" bash -eo pipefail <<'EOF'
curl -fsSL https://claude.ai/install.sh | bash
EOF
