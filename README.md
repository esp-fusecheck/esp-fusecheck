# esp-fusecheck

Pre-flight linter and headless QEMU smoke test for **ESP32-C3** Secure Boot v2, Flash Encryption, and eFuse configs before factory flashing.

> **Important:** Emulator tests (QEMU with virtual eFuses) catch configuration and boot-flow mistakes cheaply in CI, but they do **not** guarantee behavior on physical silicon. Always validate your exact factory flashing flow on sacrificial development boards before touching production units.

## What It Checks

1. **`sdkconfig` / `sdkconfig.defaults` pre-flight rules:**
   - Secure Boot v2 enabled (`CONFIG_SECURE_BOOT`, `CONFIG_SECURE_BOOT_V2_ENABLED`).
   - Flash Encryption enabled in **Release** mode — fails if **Development** mode is left on.
   - Partition table offset large enough for a signed bootloader (flags default `0x8000`).
   - Dangerous production escape hatches disabled (JTAG allowed, ROM BASIC fallback, insecure UART download mode / flash decryption over UART).
2. **`partitions.csv` rules:**
   - App partitions aligned to 64 KB (`0x10000`) boundaries.
   - No partition overlapping the bootloader or partition table offset.
   - `nvs_keys` partition present when NVS encryption is enabled.
3. **`espefuse.py summary --format json` rules (optional):**
   - `SECURE_BOOT_EN` burned.
   - `SPI_BOOT_CRYPT_CNT` permanently locked (`7` / `0b111`, not dev-mode `1`).
   - Pad/USB JTAG disabled and download mode restricted.
   - Flash encryption key blocks read- and write-protected.
4. **Headless ESP32-C3 QEMU smoke test (`scripts/qemu_smoke_test.sh`):**
   - Builds `reference-esp32c3/` with an ephemeral key, burns virtual eFuses, and asserts:
     - **Positive test:** Signed firmware boots cleanly.
     - **Negative test:** Tampered / unsigned firmware is rejected by Secure Boot v2.

## Quick Start (Local, Zero Dependencies)

Requires Python 3.9+ (standard library only):

```bash
python3 -m esp_fusecheck check \
  --sdkconfig reference-esp32c3/sdkconfig.defaults \
  --partitions reference-esp32c3/partitions.csv
```

Include an `espefuse.py summary --format json` dump:

```bash
python3 -m esp_fusecheck check \
  --sdkconfig tests/fixtures/sdkconfig.good \
  --partitions tests/fixtures/partitions.good.csv \
  --efuse tests/fixtures/efuse.good.json
```

Output JSON for CI pipelines:

```bash
python3 -m esp_fusecheck check --sdkconfig path/to/sdkconfig --format json
```

## GitHub Action Usage

```yaml
- uses: esp-fusecheck/esp-fusecheck@v1
  with:
    sdkconfig: sdkconfig.defaults
    partitions: partitions.csv
```

## ESP32-C3 Enablement Order Reminder

Per Espressif's *Security Features Enablement Workflows* for ESP32-C3, when enabling both features together:
1. Enable **Flash Encryption** first.
2. Enable **Secure Boot v2** second.
3. Prefer the **external host-based workflow** (`espsecure` / `esptool`) for repeatable factory provisioning.

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## Status & Scope (v0.1)

- Currently targets **ESP32-C3** (ESP-IDF v5.x).
- Need a human second set of eyes on your `sdkconfig`, `partitions.csv`, and `espefuse.py` dump before a production run? Open a GitHub Issue or Discussion to ask about an async pre-production review.
