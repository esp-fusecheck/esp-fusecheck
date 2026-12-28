#!/usr/bin/env bash
set -euo pipefail

# Headless ESP32-C3 QEMU Secure Boot v2 + Flash Encryption smoke test.
# Intended to run inside Espressif's official `espressif/idf:release-v5.3` container
# (or any environment with ESP-IDF + `qemu-riscv32` installed via idf_tools.py).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR="${ROOT_DIR}/reference-esp32c3"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

cp -r "${APP_DIR}" "${WORK_DIR}/app"
cd "${WORK_DIR}/app"

echo "==> Generating ephemeral CI signing key (never use in production)"
espsecure.py generate_signing_key --version 2 --scheme rsa3072 ci_ephemeral_signing_key.pem

echo "==> Building ESP32-C3 reference firmware"
idf.py set-target esp32c3
idf.py build

echo "==> Creating merged 4MB flash image and 1KB virtual eFuse file"
# Note: when Secure Boot is enabled, ESP-IDF intentionally omits bootloader.bin
# from @flash_args, so pass the signed bootloader, partition table, and app offsets explicitly.
# Use --flash_size keep so esptool does NOT patch the signed bootloader header
# (patching flash_size/mode/freq invalidates the Secure Boot v2 RSA-PSS signature).
(
  cd build
  esptool.py --chip esp32c3 merge_bin \
    --output "${WORK_DIR}/flash_ok.bin" \
    --fill-flash-size 4MB \
    --flash_mode keep --flash_freq keep --flash_size keep \
    0x0 bootloader/bootloader.bin \
    0x10000 partition_table/partition-table.bin \
    0x20000 esp_fusecheck_ref_c3.bin
)
echo "==> Preparing 1KB virtual eFuse file with ESP32-C3 chip rev v0.3 (ECO3)"
dd if=/dev/zero bs=1024 count=1 of="${WORK_DIR}/qemu_efuse_ok.bin" status=none
qemu-system-riscv32 \
  -nographic \
  -machine esp32c3 \
  -drive file="${WORK_DIR}/flash_ok.bin",if=mtd,format=raw \
  -drive file="${WORK_DIR}/qemu_efuse_ok.bin",if=none,format=raw,id=efuse \
  -global driver=nvram.esp32c3.efuse,property=drive,value=efuse \
  -global driver=esp32c3.gpio,property=strap_mode,value=0x02 \
  -serial tcp:127.0.0.1:5555,server,nowait \
  > "${WORK_DIR}/efuse_prep.log" 2>&1 &
QEMU_PREP_PID=$!
sleep 1
espefuse.py -p socket://127.0.0.1:5555 --chip esp32c3 --before no_reset --do-not-confirm burn_efuse WAFER_VERSION_MINOR_LO 3
kill "${QEMU_PREP_PID}" 2>/dev/null || true
wait "${QEMU_PREP_PID}" 2>/dev/null || true
cp "${WORK_DIR}/qemu_efuse_ok.bin" "${WORK_DIR}/qemu_efuse_tampered.bin"

echo "==> Positive test: booting signed firmware in headless QEMU"
set +e
timeout 60s qemu-system-riscv32 \
  -nographic \
  -machine esp32c3 \
  -drive file="${WORK_DIR}/flash_ok.bin",if=mtd,format=raw \
  -drive file="${WORK_DIR}/qemu_efuse_ok.bin",if=none,format=raw,id=efuse \
  -global driver=nvram.esp32c3.efuse,property=drive,value=efuse \
  -serial mon:stdio > "${WORK_DIR}/boot_ok.log" 2>&1
set -e

if grep -q "ESP_FUSECHECK_BOOT_OK" "${WORK_DIR}/boot_ok.log"; then
  echo "PASS: Signed ESP32-C3 firmware booted in QEMU."
  grep "ESP_FUSECHECK_BOOT_OK" "${WORK_DIR}/boot_ok.log"
else
  echo "FAIL: Expected ESP_FUSECHECK_BOOT_OK marker not found in QEMU output."
  tail -n 120 "${WORK_DIR}/boot_ok.log"
  exit 1
fi

echo "==> Negative test: tampering with app binary and verifying Secure Boot rejection"
python3 - <<'PY'
from pathlib import Path
p = Path("build/esp_fusecheck_ref_c3.bin")
data = bytearray(p.read_bytes())
data[0x1000] ^= 0xFF
p.write_bytes(data)
PY

(
  cd build
  esptool.py --chip esp32c3 merge_bin \
    --output "${WORK_DIR}/flash_tampered.bin" \
    --fill-flash-size 4MB \
    --flash_mode keep --flash_freq keep --flash_size keep \
    0x0 bootloader/bootloader.bin \
    0x10000 partition_table/partition-table.bin \
    0x20000 esp_fusecheck_ref_c3.bin
)

set +e
timeout 30s qemu-system-riscv32 \
  -nographic \
  -machine esp32c3 \
  -drive file="${WORK_DIR}/flash_tampered.bin",if=mtd,format=raw \
  -drive file="${WORK_DIR}/qemu_efuse_tampered.bin",if=none,format=raw,id=efuse \
  -global driver=nvram.esp32c3.efuse,property=drive,value=efuse \
  -serial mon:stdio > "${WORK_DIR}/boot_tampered.log" 2>&1
set -e

if grep -q "ESP_FUSECHECK_BOOT_OK" "${WORK_DIR}/boot_tampered.log"; then
  echo "FAIL: Tampered firmware unexpectedly booted!"
  tail -n 120 "${WORK_DIR}/boot_tampered.log"
  exit 1
fi

if grep -iEq "signature.*fail|verification failed|invalid.*image|checksum failed|hash.*fail|secure boot.*fail" "${WORK_DIR}/boot_tampered.log"; then
  echo "PASS: Tampered firmware was rejected by bootloader before app_main."
  grep -iE "signature.*fail|verification failed|invalid.*image|checksum failed|hash.*fail|secure boot.*fail" "${WORK_DIR}/boot_tampered.log" | head -n 10
else
  echo "FAIL: Tampered firmware did not print expected verification failure log."
  tail -n 120 "${WORK_DIR}/boot_tampered.log"
  exit 1
fi
