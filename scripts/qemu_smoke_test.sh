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
dd if=/dev/zero bs=1024 count=1 of="${WORK_DIR}/qemu_efuse_eco3.bin" status=none
qemu-system-riscv32 \
  -nographic \
  -machine esp32c3 \
  -drive file="${WORK_DIR}/flash_ok.bin",if=mtd,format=raw \
  -drive file="${WORK_DIR}/qemu_efuse_eco3.bin",if=none,format=raw,id=efuse \
  -global driver=nvram.esp32c3.efuse,property=drive,value=efuse \
  -global driver=esp32c3.gpio,property=strap_mode,value=0x02 \
  -serial tcp:127.0.0.1:5555,server,nowait \
  > "${WORK_DIR}/efuse_prep.log" 2>&1 &
QEMU_PREP_PID=$!
sleep 1
espefuse.py -p socket://127.0.0.1:5555 --chip esp32c3 --before no_reset --do-not-confirm burn_efuse WAFER_VERSION_MINOR_LO 3
kill "${QEMU_PREP_PID}" 2>/dev/null || true
wait "${QEMU_PREP_PID}" 2>/dev/null || true
cp "${WORK_DIR}/qemu_efuse_eco3.bin" "${WORK_DIR}/qemu_efuse_ok.bin"
cp "${WORK_DIR}/qemu_efuse_eco3.bin" "${WORK_DIR}/qemu_efuse_tampered.bin"
cp "${WORK_DIR}/qemu_efuse_eco3.bin" "${WORK_DIR}/qemu_efuse_wrongkey.bin"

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

if grep -q "ESP_FUSECHECK_BOOT_OK secure_boot=1 flash_encryption=1" "${WORK_DIR}/boot_ok.log"; then
  echo "PASS: Signed ESP32-C3 firmware booted with secure_boot=1 flash_encryption=1."
  grep -m 5 "ESP_FUSECHECK_BOOT_OK secure_boot=1 flash_encryption=1" "${WORK_DIR}/boot_ok.log"
else
  echo "FAIL: Expected 'ESP_FUSECHECK_BOOT_OK secure_boot=1 flash_encryption=1' marker not found in QEMU output."
  tail -n 120 "${WORK_DIR}/boot_ok.log"
  exit 1
fi

echo "==> Verifying Secure Download Mode locks out espefuse.py read on burned qemu_efuse_ok.bin"
qemu-system-riscv32 \
  -nographic \
  -machine esp32c3 \
  -drive file="${WORK_DIR}/flash_ok.bin",if=mtd,format=raw \
  -drive file="${WORK_DIR}/qemu_efuse_ok.bin",if=none,format=raw,id=efuse \
  -global driver=nvram.esp32c3.efuse,property=drive,value=efuse \
  -global driver=esp32c3.gpio,property=strap_mode,value=0x02 \
  -serial tcp:127.0.0.1:5556,server,nowait \
  > "${WORK_DIR}/efuse_lock_check.log" 2>&1 &
QEMU_LOCK_PID=$!
sleep 1
set +e
espefuse.py -p socket://127.0.0.1:5556 --chip esp32c3 --before no_reset summary > "${WORK_DIR}/espefuse_locked.log" 2>&1
LOCK_RC=$?
set -e
kill "${QEMU_LOCK_PID}" 2>/dev/null || true
wait "${QEMU_LOCK_PID}" 2>/dev/null || true

if [ "${LOCK_RC}" -ne 0 ] && grep -qi "Secure Download Mode is enabled" "${WORK_DIR}/espefuse_locked.log"; then
  echo "PASS: ROM Secure Download Mode blocked espefuse.py eFuse readout."
  grep -i "Secure Download Mode is enabled" "${WORK_DIR}/espefuse_locked.log"
else
  echo "FAIL: Expected Secure Download Mode to block espefuse.py summary."
  cat "${WORK_DIR}/espefuse_locked.log"
  exit 1
fi

echo "==> Negative test 1: app signed with wrong RSA-3072 key rejected by Secure Boot v2"
espsecure.py generate_signing_key --version 2 --scheme rsa3072 "${WORK_DIR}/ci_wrong_key.pem"
espsecure.py sign_data --version 2 --keyfile "${WORK_DIR}/ci_wrong_key.pem" \
  --output "${WORK_DIR}/app_wrongkey.bin" \
  build/esp_fusecheck_ref_c3-unsigned.bin
espsecure.py digest_sbv2_public_key --keyfile ci_ephemeral_signing_key.pem --output "${WORK_DIR}/sb_digest.bin"

(
  cd build
  esptool.py --chip esp32c3 merge_bin \
    --output "${WORK_DIR}/flash_wrongkey.bin" \
    --fill-flash-size 4MB \
    --flash_mode keep --flash_freq keep --flash_size keep \
    0x0 bootloader/bootloader.bin \
    0x10000 partition_table/partition-table.bin \
    0x20000 "${WORK_DIR}/app_wrongkey.bin"
)

qemu-system-riscv32 \
  -nographic \
  -machine esp32c3 \
  -drive file="${WORK_DIR}/flash_wrongkey.bin",if=mtd,format=raw \
  -drive file="${WORK_DIR}/qemu_efuse_wrongkey.bin",if=none,format=raw,id=efuse \
  -global driver=nvram.esp32c3.efuse,property=drive,value=efuse \
  -global driver=esp32c3.gpio,property=strap_mode,value=0x02 \
  -serial tcp:127.0.0.1:5557,server,nowait \
  > "${WORK_DIR}/efuse_wrongkey_prep.log" 2>&1 &
QEMU_WK_PID=$!
sleep 1
espefuse.py -p socket://127.0.0.1:5557 --chip esp32c3 --before no_reset --do-not-confirm \
  burn_key BLOCK_KEY0 "${WORK_DIR}/sb_digest.bin" SECURE_BOOT_DIGEST0
espefuse.py -p socket://127.0.0.1:5557 --chip esp32c3 --before no_reset --do-not-confirm \
  burn_efuse SECURE_BOOT_EN 1
echo "==> Dumping real ESP-IDF v5.3 espefuse.py summary --format json (before Secure Download Mode lock)"
espefuse.py -p socket://127.0.0.1:5557 --chip esp32c3 --before no_reset summary --format json --file "${WORK_DIR}/qemu_efuse_summary.json"
kill "${QEMU_WK_PID}" 2>/dev/null || true
wait "${QEMU_WK_PID}" 2>/dev/null || true

echo "==> Sample real ESP-IDF v5.3 espefuse.py JSON schema:"
python3 - "${WORK_DIR}/qemu_efuse_summary.json" <<'PY'
import json, sys
from pathlib import Path
data = json.loads(Path(sys.argv[1]).read_text())
print(f"Top-level keys count: {len(data)}")
interesting = [
    "SECURE_BOOT_EN",
    "SPI_BOOT_CRYPT_CNT",
    "SECURE_BOOT_AGGRESSIVE_REVOKE",
    "DIS_PAD_JTAG",
    "DIS_USB_JTAG",
    "DIS_DOWNLOAD_MODE",
    "ENABLE_SECURITY_DOWNLOAD",
    "DIS_DOWNLOAD_ICACHE",
    "DIS_DOWNLOAD_MANUAL_ENCRYPT",
    "SECURE_BOOT_KEY_REVOKE0",
    "SECURE_BOOT_KEY_REVOKE1",
    "SECURE_BOOT_KEY_REVOKE2",
    "KEY_PURPOSE_0",
    "KEY_PURPOSE_1",
    "KEY_PURPOSE_2",
    "KEY_PURPOSE_3",
    "KEY_PURPOSE_4",
    "KEY_PURPOSE_5",
    "BLOCK_KEY0",
    "BLOCK_KEY1",
    "WAFER_VERSION_MINOR_LO",
]
for k in interesting:
    if k in data:
        print(f"{k}: {json.dumps(data[k])}")
PY

echo "==> Verifying esp-fusecheck parses real ESP-IDF v5.3 espefuse.py JSON:"
(
  cd "${ROOT_DIR}"
  JSON_OUT="$(python3 -m esp_fusecheck check \
    --sdkconfig reference-esp32c3/sdkconfig.defaults \
    --partitions reference-esp32c3/partitions.csv \
    --efuse "${WORK_DIR}/qemu_efuse_summary.json" \
    --format json || true)"
  echo "${JSON_OUT}" | python3 -c '
import json, sys
data = json.load(sys.stdin)
by_id = {f["rule_id"]: f["message"] for f in data["findings"]}
print("Detected eFuse rules:", sorted(k for k in by_id if k.startswith("FC2")))
assert "FC202" in by_id and "is 0 " in by_id["FC202"], f"Unexpected FC202: {by_id.get(\"FC202\")}"
assert "FC203" in by_id and "FC204" in by_id and "FC207" in by_id, f"Missing rules: {sorted(by_id)}"
assert "FC201" not in by_id, f"Unexpected FC201: {by_id.get(\"FC201\")}"
print("PASS: esp-fusecheck accurately parsed real ESP-IDF v5.3 espefuse.py JSON (raw_value).")
'
)

set +e
timeout 30s qemu-system-riscv32 \
  -nographic \
  -machine esp32c3 \
  -drive file="${WORK_DIR}/flash_wrongkey.bin",if=mtd,format=raw \
  -drive file="${WORK_DIR}/qemu_efuse_wrongkey.bin",if=none,format=raw,id=efuse \
  -global driver=nvram.esp32c3.efuse,property=drive,value=efuse \
  -serial mon:stdio > "${WORK_DIR}/boot_wrongkey.log" 2>&1
set -e

if grep -q "ESP_FUSECHECK_BOOT_OK" "${WORK_DIR}/boot_wrongkey.log"; then
  echo "FAIL: Wrong-key signed firmware unexpectedly booted!"
  tail -n 120 "${WORK_DIR}/boot_wrongkey.log"
  exit 1
fi

if grep -iEq "Secure Boot V2 verification failed|Secure boot signature verification failed|Sig block .* invalid|public key.*match|no valid signature" "${WORK_DIR}/boot_wrongkey.log"; then
  echo "PASS: Wrong-key signed firmware was rejected by Secure Boot v2 signature verification."
  grep -m 10 -iE "Secure Boot V2 verification failed|Secure boot signature verification failed|Sig block .* invalid|public key.*match|no valid signature" "${WORK_DIR}/boot_wrongkey.log"
else
  echo "FAIL: Wrong-key firmware did not print expected Secure Boot v2 signature failure log."
  tail -n 120 "${WORK_DIR}/boot_wrongkey.log"
  exit 1
fi

echo "==> Negative test 2: tampering with app binary and verifying bootloader rejection"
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
  grep -m 10 -iE "signature.*fail|verification failed|invalid.*image|checksum failed|hash.*fail|secure boot.*fail" "${WORK_DIR}/boot_tampered.log"
else
  echo "FAIL: Tampered firmware did not print expected verification failure log."
  tail -n 120 "${WORK_DIR}/boot_tampered.log"
  exit 1
fi
