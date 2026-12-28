# esp-fusecheck

Pre-flight linter and headless QEMU smoke test for **ESP32-C3** Secure Boot v2, Flash Encryption, and eFuse configs before factory flashing.

**Why this exists:** ESP32 eFuses are one-time-programmable — catching dev-mode encryption flags, unlocked JTAG/UART download hatches, or mis-sized partition offsets *before* factory flashing prevents irreversible mistakes.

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
   - `nvs_keys` partition present when NVS encryption is enabled (not required with the HMAC key scheme).
3. **`espefuse.py summary --format json` rules (optional):**
   - `SECURE_BOOT_EN` burned.
   - `SPI_BOOT_CRYPT_CNT` permanently locked (`7` / `0b111`, not dev-mode `1`).
   - Pad/USB JTAG disabled and download mode restricted.
   - Flash encryption key blocks read- and write-protected.
4. **Headless ESP32-C3 QEMU smoke test (`scripts/qemu_smoke_test.sh`):**
   - Builds `reference-esp32c3/` with an ephemeral key, burns virtual eFuses, and asserts:
     - **Positive test:** Signed firmware boots cleanly.
     - **Negative tests:** An app signed with the wrong key is rejected by Secure Boot v2; a tampered image is rejected by the image checksum.

## Quick Start (Local, Zero Dependencies)

Requires Python 3.9+ (standard library only):

```bash
python3 -m esp_fusecheck check \
  --sdkconfig reference-esp32c3/sdkconfig.defaults \
  --partitions reference-esp32c3/partitions.csv
```

Or point it at a built (or `idf.py reconfigure`d) project. It reads the generated `sdkconfig` and, if set, the custom partition CSV (the Action takes `project` too):

```bash
python3 -m esp_fusecheck check --project .
```

Include an `espefuse.py summary --format json` dump:

```bash
python3 -m esp_fusecheck check \
  --sdkconfig tests/fixtures/sdkconfig.good \
  --partitions tests/fixtures/partitions.good.csv \
  --efuse tests/fixtures/efuse.good.json
```

Suppress an intentional exception by rule ID (the Action takes the same value as `ignore`). Suppressed rules are reported on stderr:

```bash
python3 -m esp_fusecheck check --sdkconfig path/to/sdkconfig --ignore FC014,FC015
```

List rule IDs (for `--ignore`):

```bash
python3 -m esp_fusecheck list-rules
```

Output JSON for CI pipelines:

```bash
python3 -m esp_fusecheck check --sdkconfig path/to/sdkconfig --format json
```

### Example Failure Output

Running against a misconfigured `sdkconfig` + `espefuse.py` dump (`tests/fixtures/sdkconfig.bad` and `efuse.bad.json`):

```text
[ERROR] FC004 (tests/fixtures/sdkconfig.bad): Flash Encryption is in DEVELOPMENT mode (allows plaintext flashing & disabling encryption).
  Fix: Switch to CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y before factory flashing.
[ERROR] FC006 (tests/fixtures/sdkconfig.bad): JTAG debugging is allowed with Secure Boot enabled. (CONFIG_SECURE_BOOT_ALLOW_JTAG=y)
  Fix: Disable CONFIG_SECURE_BOOT_ALLOW_JTAG in production.
[ERROR] FC009 (tests/fixtures/sdkconfig.bad): UART bootloader flash decryption is left enabled (allows plaintext flash readout). (CONFIG_SECURE_FLASH_UART_BOOTLOADER_ALLOW_DEC=y)
  Fix: Disable CONFIG_SECURE_FLASH_UART_BOOTLOADER_ALLOW_DEC immediately.
[ERROR] FC202 (tests/fixtures/efuse.bad.json): eFuse SPI_BOOT_CRYPT_CNT is 1 (expected 7 / 0b111 for permanent Release Flash Encryption).
  Fix: In Release mode, SPI_BOOT_CRYPT_CNT must be 7 (0b111) so Flash Encryption cannot be disabled.
[ERROR] FC205 (tests/fixtures/efuse.bad.json): BLOCK_KEY0 (XTS_AES_128_KEY) is still readable (read-protection eFuse not burned).
  Fix: Burn read-protection for BLOCK_KEY0 so software cannot dump the flash encryption key.
```

## GitHub Action Usage

```yaml
- uses: esp-fusecheck/esp-fusecheck@v1
  with:
    sdkconfig: sdkconfig.defaults
    partitions: partitions.csv
```

The Action also adds a findings table to the run's job summary page.

To show findings in GitHub code scanning, write SARIF and upload it. `if: always()` matters: the check step fails when it finds errors.

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v4
  - uses: esp-fusecheck/esp-fusecheck@v1
    with:
      sdkconfig: sdkconfig.defaults
      partitions: partitions.csv
      sarif-file: esp-fusecheck.sarif
  - uses: github/codeql-action/upload-sarif@v3
    if: always()
    with:
      sarif_file: esp-fusecheck.sarif
```

## ESP32-C3 Enablement Order Reminder

Per Espressif's *Security Features Enablement Workflows* for ESP32-C3, when enabling both features together:
1. Enable **Flash Encryption** first.
2. Enable **Secure Boot v2** second.
3. Prefer the **external host-based workflow** (`espsecure` / `esptool`) for repeatable factory provisioning.

See the full runbook: [docs/esp32c3-factory-checklist.md](docs/esp32c3-factory-checklist.md).

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## Status & Scope (v0.1)

- Currently targets **ESP32-C3** (ESP-IDF v5.x).
- Need a human second set of eyes before a production run? **Don't post live keys or production dumps publicly** — open a GitHub Issue or Discussion to request a private async pre-production review.
