#!/usr/bin/env bash
set -euo pipefail
root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/exynos-probe.XXXXXX")"
trap 'find "${tmp}" -depth -delete' EXIT
cd -- "${root}"

aarch64-linux-gnu-as -o "${tmp}/start.o" loader/start.S
flags=(
    --target=aarch64-none-elf -Oz -ffreestanding -nostdlib -fno-builtin
    -fno-stack-protector -fomit-frame-pointer -fno-unwind-tables
    -fno-asynchronous-unwind-tables -mgeneral-regs-only -fno-pic -fno-pie
    -fno-unroll-loops -ffunction-sections -fdata-sections -I. -Iloader
)
clang "${flags[@]}" -c loader/probe.c -o "${tmp}/probe.o"
aarch64-linux-gnu-ld -T link.ld --build-id=none --gc-sections \
    -o "${tmp}/probe.elf" "${tmp}/start.o" "${tmp}/probe.o"
aarch64-linux-gnu-objcopy -O binary -j .code "${tmp}/probe.elf" loader_probe.bin
install -m 0644 "${tmp}/probe.elf" loader_probe.elf
size=$(stat -c %s loader_probe.bin)
echo "probe size $size (max 0xee0)"
[ "$size" -le $((0xee0)) ]
sha256sum loader_probe.bin
