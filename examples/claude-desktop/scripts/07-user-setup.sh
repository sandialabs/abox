#!/bin/bash
# Set password for the RDP login user and display connection instructions
set -e

echo "$ABOX_USER:$ABOX_USER" | chpasswd

echo ""
echo "======================================================"
echo "Claude Desktop with GNOME and xrdp installed successfully!"
echo "======================================================"
echo ""
echo "After 'abox up' completes, run:"
echo "  abox forward add claude-desktop 3389:3389"
echo ""
echo "Then connect via RDP to localhost:3389"
echo "  Username: $ABOX_USER"
echo "  Password: $ABOX_USER"
echo ""
echo "Launch \"Claude\" from the app grid, or run claude-desktop in a terminal."
echo ""
