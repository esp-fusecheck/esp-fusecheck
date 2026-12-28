# Changelog

## Unreleased

### Fixed
- `FC104` false positive when the `nvs_keys` partition uses a numeric type or subtype.
- Docs: the factory checklist and README overstated the `nvs_keys` requirement, the `merge_bin` flag warning and what the tamper test proves.

## 0.1.1

### Fixed
- `FC104` false positive: it no longer fires when `CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC=y`, which needs no `nvs_keys` partition.

## 0.1.0

First release. Targets ESP32-C3 with ESP-IDF v5.x.

### Checks
- `sdkconfig`: Secure Boot v2, Flash Encryption release mode, debug and download escape hatches, partition table offset, signing key path.
- `partitions.csv`: overlap, app alignment, sizes, `nvs_keys`.
- `espefuse.py summary --format json` dumps: Secure Boot, encryption counter, JTAG, download mode, key protection, plus aggressive revoke, exhausted digest slots and no spare key block (`FC207`–`FC209`). The JSON schema is checked against real `espefuse.py v4.14.0` output (ESP-IDF v5.3); `SPI_BOOT_CRYPT_CNT` is read from `raw_value`.

### CLI
- Text, JSON, SARIF 2.1.0 and Markdown output; `--output` and `--summary-file`.
- `--strict`, `--ignore` (ignored rules are reported), `--project` auto-discovery, `list-rules`.
- Exit codes: `0` pass, `1` findings, `2` usage or input error.

### GitHub Action
- Inputs for every check option, SARIF file output, job summary table.
- Inputs are passed through environment variables, not interpolated into the shell script.

### CI and reference project
- Headless QEMU boot of a signed, encrypted ESP32-C3 reference app, plus two rejection tests: a tampered image (fails the image checksum) and an app signed with the wrong key (fails Secure Boot v2 signature verification).
- Confirms Secure Download Mode blocks eFuse readout, and runs the linter on a live eFuse JSON dump taken before that lock.

### Docs
- [ESP32-C3 factory provisioning checklist](docs/esp32c3-factory-checklist.md). Not yet run on physical hardware.

### Limits
- Emulator results do not guarantee behaviour on physical silicon.
