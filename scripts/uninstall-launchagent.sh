#!/bin/sh
set -eu
DEST="$HOME/Library/LaunchAgents/fr.m2.avance.agent.plist"
launchctl bootout "gui/$(id -u)" "$DEST" 2>/dev/null || true
rm -f "$DEST"
echo "Agent désinstallé."
