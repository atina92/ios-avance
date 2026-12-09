#!/bin/sh
# Installe l'agent comme LaunchAgent utilisateur (relance automatique, D3).
# Prérequis : AvanceAgent.app copiée dans /Applications (Product > Archive, ou copie depuis Products).
set -eu
PLIST_NAME="fr.m2.avance.agent.plist"
SRC="$(cd "$(dirname "$0")/.." && pwd)/Apps/macOS/LaunchAgent/$PLIST_NAME"
DEST="$HOME/Library/LaunchAgents/$PLIST_NAME"
DOMAIN="gui/$(id -u)"

if [ ! -x /Applications/AvanceAgent.app/Contents/MacOS/AvanceAgent ]; then
  echo "AvanceAgent.app introuvable dans /Applications" >&2
  exit 1
fi

mkdir -p "$HOME/Library/LaunchAgents"
launchctl bootout "$DOMAIN" "$DEST" 2>/dev/null || true
cp "$SRC" "$DEST"
launchctl bootstrap "$DOMAIN" "$DEST"
echo "Agent installé. Test D3 : kill -9 \$(pgrep AvanceAgent) puis pgrep AvanceAgent quelques secondes après."
