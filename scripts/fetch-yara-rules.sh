#!/bin/sh
# Clone the Yara-Rules community ruleset (GPL-2.0) into third_party/yara-rules.
# File Doctor compiles every .yar file it can and skips the ones that need
# includes or externals it does not have. Re-run this when you want newer rules.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
dest="$root/third_party/yara-rules"
tmp=$(mktemp -d)
git clone --depth 1 https://github.com/Yara-Rules/rules.git "$tmp/rules"
rm -rf "$dest"
mkdir -p "$(dirname "$dest")"
mv "$tmp/rules" "$dest"
rm -rf "$tmp"
echo "Yara-Rules is in $dest"
