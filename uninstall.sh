#!/bin/sh
# Uninstall agy-manager (preserves encrypted accounts and key by default; pass --purge to remove everything).
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec sh "$SCRIPT_DIR/install.sh" --uninstall "$@"
