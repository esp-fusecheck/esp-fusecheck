# Changelog

## 0.1.0 (unreleased)

First release. Targets ESP32-C3 with ESP-IDF v5.x.

### Checks
- `sdkconfig`: Secure Boot v2, Flash Encryption release mode, debug and download escape hatches, partition table offset, signing key path.
- `partitions.csv`: overlap, app alignment, sizes, `nvs_keys`.
- `espefuse.py summary --format json` dumps: Secure Boot, encryption counter, JTAG, download mode, key protection. Not yet verified against real `espefuse.py` output.

### CLI
- Text, JSON, SARIF 2.1.0 and Markdown output; `--output` and `--summary-file`.
- `--strict`, `--ignore` (ignored rules are reported), `--project` auto-discovery, `list-rules`.
- Exit codes: `0` pass, `1` findings, `2` usage or input error.

### GitHub Action
- Inputs for every check option, SARIF file output, job summary table.
- Inputs are passed through environment variables, not interpolated into the shell script.

### CI and reference project
- Headless QEMU boot of a signed, encrypted ESP32-C3 reference app, plus rejection of a tampered image. The tamper test currently fails the image checksum; it does not yet prove signature rejection.

### Limits
- Emulator results do not guarantee behaviour on physical silicon.
