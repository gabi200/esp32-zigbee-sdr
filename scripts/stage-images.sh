#!/usr/bin/env bash
# Copies the firmware images that `make -C firmware images` builds into the Python package, so that `espdr-rx`, `espdr-tx` and `espdr-154` find them.
set -euo pipefail
cd "$(dirname "$0")/.."
dst=src/espdr/images
mkdir -p "$dst"
cp firmware/build-rx/iq-source.bin "$dst/rx.bin"
cp firmware/build-tx/iq-source.bin "$dst/tx.bin"
cp firmware/build-154/iq-source.bin "$dst/154.bin"
cp firmware/flash/bootloader.bin firmware/flash/partition-table.bin "$dst/"
( cd "$dst" && sha256sum rx.bin tx.bin 154.bin bootloader.bin partition-table.bin > SHA256SUMS.txt )
echo "staged in $dst:"; ls -l "$dst"
