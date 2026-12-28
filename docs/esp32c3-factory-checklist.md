# ESP32-C3 Factory Provisioning Checklist (ESP-IDF v5.3)

A repeatable, operator-ready checklist for enabling **Flash Encryption (Release mode)** and **Secure Boot v2** on **ESP32-C3** using Espressif's **external host-based workflow**.

> **Safety Warning:** ESP32-C3 eFuses are **one-time-programmable (OTP)**. Mistakes are irreversible and can permanently brick units or leave secrets exposed. Always run this exact sequence on **2–3 sacrificial dev boards** before touching a production batch.
>
> **Emulator vs. Silicon:** Passing `esp-fusecheck` and the headless QEMU smoke test proves config rules, partition offsets, and boot/rejection wiring — it does **not** prove physical strap/USB-JTAG behavior, flash-chip timing, power-loss safety mid-burn, or real-silicon eFuse parity.

---

## Official References

- [ESP-IDF v5.3 — Security Features Enablement Workflows (ESP32-C3)](https://docs.espressif.com/projects/esp-idf/en/v5.3/esp32c3/security/security-features-enablement-workflows.html)
- [ESP-IDF v5.3 — Secure Boot v2 (ESP32-C3)](https://docs.espressif.com/projects/esp-idf/en/v5.3/esp32c3/security/secure-boot-v2.html)
- [ESP-IDF v5.3 — Flash Encryption (ESP32-C3)](https://docs.espressif.com/projects/esp-idf/en/v5.3/esp32c3/security/flash-encryption.html)
- [ESP-IDF v5.3 — eFuse Manager (`espefuse.py`)](https://docs.espressif.com/projects/esp-idf/en/v5.3/esp32c3/api-reference/system/efuse.html)

---

## 0. Pre-Flight Gates (Before Touching Any Board)

- [ ] **Chip revision:** Confirm target hardware is ESP32-C3 **v0.3 (ECO3) or later** (matches `CONFIG_ESP32C3_REV_MIN_3` default in ESP-IDF v5.3).
- [ ] **Keys stored offline:**
  - Secure Boot v2 RSA-3072 signing key(s) generated and backed up offline / in HSM — **never** committed to git.
  - Per-device Flash Encryption keys (XTS-AES-128, 32 bytes / 256-bit key in `BLOCK_KEYx` for `XTS_AES_128_KEY`) generated uniquely per device (never reuse a single key across a fleet).
- [ ] **Static config lint passes:**
  ```bash
  python3 -m esp_fusecheck check --project . --strict
  ```
- [ ] **Key config checks confirmed:**
  - `CONFIG_SECURE_BOOT=y` and `CONFIG_SECURE_BOOT_V2_ENABLED=y`
  - `CONFIG_SECURE_FLASH_ENC_ENABLED=y` and `CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y` (never `DEVELOPMENT` for production)
  - `CONFIG_PARTITION_TABLE_OFFSET=0x10000` (or large enough for signed bootloader size + headroom; default `0x8000` is too small)
  - `CONFIG_SECURE_BOOT_ALLOW_JTAG`, `CONFIG_SECURE_BOOT_ALLOW_ROM_BASIC`, and `CONFIG_SECURE_FLASH_UART_BOOTLOADER_ALLOW_{ENC,DEC,CACHE}` all **disabled**
  - `CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE=y` (or permanent download mode disable if no recovery/re-flash is needed)
- [ ] **App partitions** are 64 KB (`0x10000`) aligned and do not overlap the partition table offset.
- [ ] If `CONFIG_NVS_ENCRYPTION=y` with the flash-encryption key scheme, confirm `partitions.csv` includes an `nvs_keys` partition (at least `0x1000`). The HMAC scheme (`CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC=y`) does not need one.

---

## 1. Build & Sign Images

1. Build the bootloader, partition table, and app binaries (`idf.py build`).
2. Sign the bootloader and app binaries with your production Secure Boot v2 RSA-3072 key (if signing externally instead of during the build):
   ```bash
   espsecure.py sign_data --version 2 --keyfile <sbv2_key.pem> \
     --output bootloader-signed.bin build/bootloader/bootloader-unsigned.bin

   espsecure.py sign_data --version 2 --keyfile <sbv2_key.pem> \
     --output app-signed.bin build/<app>-unsigned.bin
   ```
3. Compute the Secure Boot v2 public key digest to burn into eFuse:
   ```bash
   espsecure.py digest_sbv2_public_key --keyfile <sbv2_key.pem> \
     --output sbv2_digest.bin
   ```
4. **Watch out for two real ESP-IDF / `esptool.py` footguns:**
   - **Missing bootloader in `@flash_args`:** When Secure Boot is enabled, ESP-IDF intentionally omits `bootloader.bin` from `build/flash_args`. Always pass `0x0 bootloader-signed.bin` explicitly when assembling factory images or flashing fresh boards.
   - **`merge_bin` rewriting the signed bootloader header:** `--flash_mode`, `--flash_freq` or `--flash_size` values that differ from the bootloader's header change its bytes and invalidate the signature (`Sig block 0 invalid: Image digest does not match`, `error 8194`). Our CI hit this when passing `dio`, `80m` and `4MB` together; we have not isolated which flag caused it. Pass `keep` for all three, and check that no `ESPTOOL_F*` environment variables override them:
     ```bash
     esptool.py --chip esp32c3 merge_bin \
       --output factory_merged.bin \
       --fill-flash-size 4MB \
       --flash_mode keep --flash_freq keep --flash_size keep \
       0x0 bootloader-signed.bin \
       0x10000 build/partition_table/partition-table.bin \
       0x20000 app-signed.bin
     ```

---

## 2. Provisioning Order (External Host-Based Workflow)

Per Espressif's *Security Features Enablement Workflows* for ESP32-C3, enable **Flash Encryption first**, then **Secure Boot v2 second**.

> Always confirm exact key-block slots (`BLOCK_KEY0`..`BLOCK_KEY5`) with `espefuse.py -p $PORT summary` before burning.

### Step A — Flash Encryption (First)

1. Generate a **unique** per-device 256-bit Flash Encryption key (`XTS_AES_128_KEY`):
   ```bash
   espsecure.py generate_flash_encryption_key fe_key_device.bin
   ```
2. Burn the Flash Encryption key (example using `BLOCK_KEY0`; automatically read/write-protects the block on ESP32-C3 — verify in summary):
   ```bash
   espefuse.py -p "$PORT" --chip esp32c3 burn_key BLOCK_KEY0 fe_key_device.bin XTS_AES_128_KEY
   ```
3. Pre-encrypt the signed bootloader, partition table, and signed app for that specific device:
   ```bash
   espsecure.py encrypt_flash_data --aes_xts --keyfile fe_key_device.bin --address 0x0 \
     --output bootloader-enc.bin bootloader-signed.bin
   espsecure.py encrypt_flash_data --aes_xts --keyfile fe_key_device.bin --address 0x10000 \
     --output partition-table-enc.bin build/partition_table/partition-table.bin
   espsecure.py encrypt_flash_data --aes_xts --keyfile fe_key_device.bin --address 0x20000 \
     --output app-enc.bin app-signed.bin
   ```
4. Flash the encrypted binaries (using `--no-stub` or standard flash per your fixture setup):
   ```bash
   esptool.py -p "$PORT" --chip esp32c3 write_flash \
     --flash_mode keep --flash_freq keep --flash_size keep \
     0x0 bootloader-enc.bin \
     0x10000 partition-table-enc.bin \
     0x20000 app-enc.bin
   ```
5. Enable permanent **Release** Flash Encryption (`SPI_BOOT_CRYPT_CNT = 7`, `0b111`):
   ```bash
   espefuse.py -p "$PORT" --chip esp32c3 burn_efuse SPI_BOOT_CRYPT_CNT 7
   ```
6. Burn Flash Encryption hardening eFuses (verify against your `sdkconfig` and recovery policy):
   ```bash
   espefuse.py -p "$PORT" --chip esp32c3 burn_efuse \
     DIS_DOWNLOAD_ICACHE 1 \
     DIS_DOWNLOAD_MANUAL_ENCRYPT 1
   ```

### Step B — Secure Boot v2 (Second)

1. Burn the Secure Boot v2 public key digest into an **unused** key block (example: `BLOCK_KEY1`):
   ```bash
   espefuse.py -p "$PORT" --chip esp32c3 burn_key BLOCK_KEY1 sbv2_digest.bin SECURE_BOOT_DIGEST0
   ```
2. Enable Secure Boot v2 enforcement:
   ```bash
   espefuse.py -p "$PORT" --chip esp32c3 burn_efuse SECURE_BOOT_EN 1
   ```
3. Optional hardening: consider `SECURE_BOOT_AGGRESSIVE_REVOKE 1` if you provision multiple key digests (`DIGEST0..2`) and want immediate revocation on mismatch.
4. **Snapshot `espefuse.py summary --format json` *before* burning `ENABLE_SECURITY_DOWNLOAD` or `DIS_DOWNLOAD_MODE`:** once Secure Download Mode or disabled download mode is burned, `espefuse.py` can no longer read eFuses over serial (do **not** commit or share production dumps publicly):
   ```bash
   espefuse.py -p "$PORT" --chip esp32c3 summary --format json --file efuse_unit_prelock.json
   ```
5. Lock down JTAG and ROM download mode (**last step**):
   ```bash
   espefuse.py -p "$PORT" --chip esp32c3 burn_efuse \
     DIS_PAD_JTAG 1 \
     DIS_USB_JTAG 1 \
     ENABLE_SECURITY_DOWNLOAD 1
   ```
   *(If your product requires permanently disabling UART download mode instead of Security Download Mode, burn `DIS_DOWNLOAD_MODE 1` — note that this removes all serial recovery paths.)*

---

## 3. Post-Burn Verification (Per Unit / Sampled Audit)

1. Run `esp-fusecheck` against the pre-lock snapshot (or a summary dumped from firmware via `esp_efuse_read_field_*` after lockdown):
   ```bash
   python3 -m esp_fusecheck check --project . --efuse efuse_unit_prelock.json
   ```
2. Confirm ROM download mode is actually locked on the finished unit (`espefuse.py -p "$PORT" summary` should report `Secure Download Mode is enabled` / fail to read eFuses).
3. Power-cycle the board (hard reset, not just software reset) and verify:
   - [ ] Signed app boots cleanly.
   - [ ] `esp_secure_boot_enabled()` reports `true`.
   - [ ] `esp_flash_encryption_enabled()` reports `true`.
   - [ ] Re-verify OTA update flow works with the **same** signing key and encrypted/plaintext delivery path as designed.

---

## 4. Sacrificial Board Destructive Tests (Once per Release)

On **sacrificial** ESP32-C3 hardware (not customer units):
- [ ] **Wrong-key app rejected:** Flash/OTA an app signed with a different RSA-3072 key and confirm bootloader refuses to boot it.
- [ ] **Tampered app rejected:** Flip a byte in the app partition and confirm boot fails.
- [ ] **JTAG locked:** Confirm pad JTAG and USB-JTAG cannot attach or read flash/RAM.
- [ ] **Download mode locked:** Confirm `esptool.py read_flash` fails in ROM download mode (no plaintext readout).
- [ ] **Power-loss spot check:** Verify how your factory fixture handles a cable disconnect or power glitch during provisioning (never assume a partially burned board is recoverable).
