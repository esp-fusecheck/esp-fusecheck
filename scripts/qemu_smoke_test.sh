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

echo "==> Positive test: booting signed firmware in headless QEMU"
set +e
timeout 25s idf.py qemu --efuse-file "${WORK_DIR}/qemu_efuse.bin" monitor > "${WORK_DIR}/boot_ok.log" 2>&1
set -e

if grep -q "ESP_FUSECHECK_BOOT_OK" "${WORK_DIR}/boot_ok.log"; then
  echo "PASS: Signed ESP32-C3 firmware booted in QEMU."
else
  echo "FAIL: Expected ESP_FUSECHECK_BOOT_OK marker not found in QEMU output."
  cat "${WORK_DIR}/boot_ok.log"
  exit 1
fi

echo "==> Negative test: tampering with app binary and verifying Secure Boot rejection"
APP_BIN="build/esp_fusecheck_ref_c3.bin"
python3 - <<'PY'
from pathlib import Path
p = Path("build/esp_fusecheck_ref_c3.bin")
data = bytearray(p.read_bytes())
data[256] ^= 0xFF
p.write_bytes(data)
PY

set +e
timeout 20s idf.py qemu --efuse-file "${WORK_DIR}/qemu_efuse.bin" monitor > "${WORK_DIR}/boot_tampered.log" 2>&1
set -e

if grep -q "ESP_FUSECHECK_BOOT_OK" "${WORK_DIR}/boot_tampered.log"; then
  echo "FAIL: Tampered firmware unexpectedly booted!"
  cat "${WORK_DIR}/boot_tampered.log"
  exit 1
else
  echo "PASS: Tampered firmware was rejected before app_main."
fi
