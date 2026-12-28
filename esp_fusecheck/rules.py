"""Core pre-flight check rules for ESP32-C3 production security configs."""

from __future__ import annotations

import csv
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str  # "ERROR" | "WARN" | "INFO"
    source: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def parse_sdkconfig(path: Path) -> dict[str, str]:
    """Parse an ESP-IDF sdkconfig or sdkconfig.defaults file into key -> raw value."""
    config: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("#"):
            # Handle "# CONFIG_FOO is not set"
            m = re.match(r"^#\s+(CONFIG_[A-Za-z0-9_]+)\s+is not set$", line)
            if m:
                config[m.group(1)] = "n"
            continue
        if "=" in line:
            key, val = line.split("=", 1)
            config[key.strip()] = val.strip().strip('"')
    return config


def _is_enabled(cfg: dict[str, str], key: str) -> bool:
    return cfg.get(key) == "y"


def _parse_int(value: str | None) -> int | None:
    if value is None:
        return None
    s = value.strip()
    if not s:
        return None
    multipliers = {"k": 1024, "m": 1024 * 1024}
    suffix = s[-1].lower()
    if suffix in multipliers and not s.lower().startswith("0x"):
        try:
            return int(s[:-1], 0) * multipliers[suffix]
        except ValueError:
            return None
    try:
        return int(s, 0)
    except ValueError:
        return None


def check_sdkconfig(cfg: dict[str, str], source: str = "sdkconfig") -> list[Finding]:
    findings: list[Finding] = []

    target = cfg.get("CONFIG_IDF_TARGET", "").lower()
    if target and target != "esp32c3":
        findings.append(
            Finding(
                rule_id="FC000",
                severity="WARN",
                source=source,
                message=f"Target is '{target}'; v0.1 rules are calibrated for 'esp32c3'.",
                remediation="Verify chip-specific eFuse names and offsets against Espressif docs for your target.",
            )
        )

    sb_enabled = _is_enabled(cfg, "CONFIG_SECURE_BOOT") or _is_enabled(
        cfg, "CONFIG_SECURE_BOOT_V2_ENABLED"
    )
    fe_enabled = _is_enabled(cfg, "CONFIG_SECURE_FLASH_ENC_ENABLED")

    if not sb_enabled:
        findings.append(
            Finding(
                rule_id="FC001",
                severity="ERROR",
                source=source,
                message="Secure Boot v2 is not enabled (CONFIG_SECURE_BOOT / CONFIG_SECURE_BOOT_V2_ENABLED).",
                remediation="Set CONFIG_SECURE_BOOT=y and CONFIG_SECURE_BOOT_V2_ENABLED=y for production builds.",
            )
        )
    elif not _is_enabled(cfg, "CONFIG_SECURE_BOOT_V2_ENABLED"):
        findings.append(
            Finding(
                rule_id="FC002",
                severity="ERROR",
                source=source,
                message="CONFIG_SECURE_BOOT=y is set without CONFIG_SECURE_BOOT_V2_ENABLED=y.",
                remediation="Enable CONFIG_SECURE_BOOT_V2_ENABLED=y (ESP32-C3 uses Secure Boot v2).",
            )
        )

    if not fe_enabled:
        findings.append(
            Finding(
                rule_id="FC003",
                severity="ERROR",
                source=source,
                message="Flash Encryption is not enabled (CONFIG_SECURE_FLASH_ENC_ENABLED).",
                remediation="Set CONFIG_SECURE_FLASH_ENC_ENABLED=y and CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y.",
            )
        )
    else:
        if _is_enabled(cfg, "CONFIG_SECURE_FLASH_ENCRYPTION_MODE_DEVELOPMENT"):
            findings.append(
                Finding(
                    rule_id="FC004",
                    severity="ERROR",
                    source=source,
                    message="Flash Encryption is in DEVELOPMENT mode (allows plaintext flashing & disabling encryption).",
                    remediation="Switch to CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y before factory flashing.",
                )
            )
        elif not _is_enabled(cfg, "CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE"):
            findings.append(
                Finding(
                    rule_id="FC005",
                    severity="WARN",
                    source=source,
                    message="CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y is not explicitly set.",
                    remediation="Explicitly set CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y in sdkconfig.defaults.",
                )
            )

    # Dangerous escape hatches in production
    dangerous_flags = [
        (
            "FC006",
            "CONFIG_SECURE_BOOT_ALLOW_JTAG",
            "JTAG debugging is allowed with Secure Boot enabled.",
            "Disable CONFIG_SECURE_BOOT_ALLOW_JTAG in production.",
        ),
        (
            "FC007",
            "CONFIG_SECURE_BOOT_ALLOW_ROM_BASIC",
            "ROM BASIC interpreter fallback is allowed.",
            "Disable CONFIG_SECURE_BOOT_ALLOW_ROM_BASIC in production.",
        ),
        (
            "FC008",
            "CONFIG_SECURE_FLASH_UART_BOOTLOADER_ALLOW_ENC",
            "UART bootloader flash encryption is left enabled (development setting).",
            "Disable CONFIG_SECURE_FLASH_UART_BOOTLOADER_ALLOW_ENC in Release mode.",
        ),
        (
            "FC009",
            "CONFIG_SECURE_FLASH_UART_BOOTLOADER_ALLOW_DEC",
            "UART bootloader flash decryption is left enabled (allows plaintext flash readout).",
            "Disable CONFIG_SECURE_FLASH_UART_BOOTLOADER_ALLOW_DEC immediately.",
        ),
        (
            "FC010",
            "CONFIG_SECURE_FLASH_UART_BOOTLOADER_ALLOW_CACHE",
            "UART bootloader flash cache access is left enabled.",
            "Disable CONFIG_SECURE_FLASH_UART_BOOTLOADER_ALLOW_CACHE in production.",
        ),
        (
            "FC011",
            "CONFIG_SECURE_INSECURE_ALLOW_DL_MODE",
            "Insecure UART ROM download mode is explicitly allowed.",
            "Use CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE=y or disable download mode permanently.",
        ),
    ]
    for rule_id, key, msg, fix in dangerous_flags:
        if _is_enabled(cfg, key):
            findings.append(
                Finding(
                    rule_id=rule_id,
                    severity="ERROR",
                    source=source,
                    message=f"{msg} ({key}=y)",
                    remediation=fix,
                )
            )

    # Partition table offset check when Secure Boot is enabled
    pt_offset = _parse_int(cfg.get("CONFIG_PARTITION_TABLE_OFFSET"))
    if sb_enabled:
        if pt_offset is None:
            findings.append(
                Finding(
                    rule_id="FC012",
                    severity="WARN",
                    source=source,
                    message="CONFIG_PARTITION_TABLE_OFFSET is not explicitly set (ESP-IDF default 0x8000 is often too small for a signed bootloader).",
                    remediation="Set CONFIG_PARTITION_TABLE_OFFSET=0x10000 (or >= 0xD000 after checking bootloader size).",
                )
            )
        elif pt_offset <= 0x8000:
            findings.append(
                Finding(
                    rule_id="FC013",
                    severity="ERROR",
                    source=source,
                    message=f"CONFIG_PARTITION_TABLE_OFFSET={hex(pt_offset)} is too small for Secure Boot v2 + Flash Encryption bootloader.",
                    remediation="Increase CONFIG_PARTITION_TABLE_OFFSET to at least 0xD000 (0x10000 recommended).",
                )
            )
        elif pt_offset < 0x10000:
            findings.append(
                Finding(
                    rule_id="FC014",
                    severity="WARN",
                    source=source,
                    message=f"CONFIG_PARTITION_TABLE_OFFSET={hex(pt_offset)} may be tight for Secure Boot v2 + Flash Encryption.",
                    remediation="Consider 0x10000 for headroom across future ESP-IDF bootloader upgrades.",
                )
            )

    # Check if signing key path looks committed or missing when build-signed is on
    if _is_enabled(cfg, "CONFIG_SECURE_BOOT_BUILD_SIGNED_BINARIES"):
        key_path = cfg.get("CONFIG_SECURE_BOOT_SIGNING_KEY", "")
        if key_path and not key_path.startswith("/") and "ci" not in key_path.lower():
            findings.append(
                Finding(
                    rule_id="FC015",
                    severity="WARN",
                    source=source,
                    message=f"CONFIG_SECURE_BOOT_SIGNING_KEY='{key_path}' is a relative path; ensure production private keys are never committed to git.",
                    remediation="Keep production signing keys outside the repo / in an HSM or external signing step.",
                )
            )

    return findings


def check_partitions(
    path: Path, cfg: dict[str, str] | None = None
) -> list[Finding]:
    findings: list[Finding] = []
    source = str(path)
    cfg = cfg or {}

    pt_offset = _parse_int(cfg.get("CONFIG_PARTITION_TABLE_OFFSET"))
    min_usable_offset = (pt_offset + 0x1000) if pt_offset is not None else 0x9000

    has_nvs_keys = False
    rows: list[tuple[int, str, str, str, int | None, int | None]] = []

    with path.open("r", encoding="utf-8") as f:
        for lineno, raw in enumerate(f, start=1):
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = [p.strip() for p in next(csv.reader([stripped]))]
            if len(parts) < 5:
                findings.append(
                    Finding(
                        rule_id="FC100",
                        severity="ERROR",
                        source=f"{source}:{lineno}",
                        message=f"Malformed partition row (expected at least 5 columns): {stripped}",
                        remediation="Use ESP-IDF CSV format: Name, Type, SubType, Offset, Size, Flags",
                    )
                )
                continue
            name, ptype, subtype, offset_s, size_s = parts[:5]
            offset = _parse_int(offset_s) if offset_s else None
            size = _parse_int(size_s) if size_s else None
            # ESP-IDF also accepts numbers here: nvs_keys is data (0x01) subtype 0x04.
            if subtype == "nvs_keys" or (ptype in ("data", "0x01", "1") and _parse_int(subtype) == 4):
                has_nvs_keys = True
            rows.append((lineno, name, ptype, subtype, offset, size))

    for lineno, name, ptype, subtype, offset, size in rows:
        if offset is not None and offset < min_usable_offset:
            findings.append(
                Finding(
                    rule_id="FC101",
                    severity="ERROR",
                    source=f"{source}:{lineno}",
                    message=f"Partition '{name}' offset {hex(offset)} overlaps partition table area (must be >= {hex(min_usable_offset)}).",
                    remediation=f"Move partition '{name}' to at least {hex(min_usable_offset)}.",
                )
            )
        if ptype == "app" and offset is not None and (offset % 0x10000) != 0:
            findings.append(
                Finding(
                    rule_id="FC102",
                    severity="ERROR",
                    source=f"{source}:{lineno}",
                    message=f"App partition '{name}' offset {hex(offset)} is not 64 KB (0x10000) aligned.",
                    remediation="Align all 'app' partition offsets to 0x10000 multiples.",
                )
            )
        if size is None or size <= 0:
            findings.append(
                Finding(
                    rule_id="FC103",
                    severity="ERROR",
                    source=f"{source}:{lineno}",
                    message=f"Partition '{name}' has invalid or missing size.",
                    remediation="Specify a valid size (e.g., 1M, 0x100000, 24K).",
                )
            )

    # The HMAC key scheme derives NVS keys from eFuse and needs no nvs_keys partition.
    uses_hmac = _is_enabled(cfg, "CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC")
    if _is_enabled(cfg, "CONFIG_NVS_ENCRYPTION") and not uses_hmac and not has_nvs_keys:
        findings.append(
            Finding(
                rule_id="FC104",
                severity="ERROR",
                source=source,
                message="CONFIG_NVS_ENCRYPTION=y is enabled, but partitions.csv has no 'nvs_keys' partition.",
                remediation="Add an encrypted 'nvs_keys' data partition (at least 0x1000 bytes) to partitions.csv.",
            )
        )

    return findings


def _efuse_val(data: dict[str, Any], key: str) -> Any:
    entry = data.get(key)
    if isinstance(entry, dict):
        return entry.get("value")
    return entry


def _efuse_entry(data: dict[str, Any], key: str) -> dict[str, Any]:
    entry = data.get(key)
    return entry if isinstance(entry, dict) else {}


def _truthy_fuse(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        return val != 0
    if isinstance(val, str):
        return val.strip().lower() in {"true", "1", "yes", "enabled"}
    return False


def check_efuse_json(path: Path) -> list[Finding]:
    """Check `espefuse.py summary --format json` output for ESP32-C3 production readiness."""
    findings: list[Finding] = []
    source = str(path)
    data = json.loads(path.read_text(encoding="utf-8"))

    # Support both top-level dict and {"efuses": {...}} wrapper
    fuses: dict[str, Any] = data.get("efuses", data) if isinstance(data, dict) else {}

    if not _truthy_fuse(_efuse_val(fuses, "SECURE_BOOT_EN")):
        findings.append(
            Finding(
                rule_id="FC201",
                severity="ERROR",
                source=source,
                message="eFuse SECURE_BOOT_EN is not burned.",
                remediation="Burn Secure Boot v2 key digest and SECURE_BOOT_EN (after Flash Encryption is enabled).",
            )
        )

    crypt_entry = _efuse_entry(fuses, "SPI_BOOT_CRYPT_CNT")
    # Real `espefuse.py summary --format json` (v4.14+) puts a human string
    # ("Disable"/"Enable") in "value" and the numeric bitfield ("0x0".."0x7") in "raw_value".
    crypt_cnt = crypt_entry.get("raw_value") if "raw_value" in crypt_entry else _efuse_val(fuses, "SPI_BOOT_CRYPT_CNT")
    if isinstance(crypt_cnt, str):
        parsed = _parse_int(crypt_cnt)
        crypt_cnt = parsed if parsed is not None else crypt_cnt
    if crypt_cnt != 7:
        findings.append(
            Finding(
                rule_id="FC202",
                severity="ERROR",
                source=source,
                message=f"eFuse SPI_BOOT_CRYPT_CNT is {crypt_cnt!r} (expected 7 / 0b111 for permanent Release Flash Encryption).",
                remediation="In Release mode, SPI_BOOT_CRYPT_CNT must be 7 (0b111) so Flash Encryption cannot be disabled.",
            )
        )

    if not _truthy_fuse(_efuse_val(fuses, "DIS_PAD_JTAG")) or not _truthy_fuse(
        _efuse_val(fuses, "DIS_USB_JTAG")
    ):
        findings.append(
            Finding(
                rule_id="FC203",
                severity="ERROR",
                source=source,
                message="JTAG eFuses (DIS_PAD_JTAG / DIS_USB_JTAG) are not both burned.",
                remediation="Burn DIS_PAD_JTAG and DIS_USB_JTAG for production units.",
            )
        )

    dis_dl = _truthy_fuse(_efuse_val(fuses, "DIS_DOWNLOAD_MODE"))
    sec_dl = _truthy_fuse(_efuse_val(fuses, "ENABLE_SECURITY_DOWNLOAD"))
    if not (dis_dl or sec_dl):
        findings.append(
            Finding(
                rule_id="FC204",
                severity="ERROR",
                source=source,
                message="Neither DIS_DOWNLOAD_MODE nor ENABLE_SECURITY_DOWNLOAD is burned (open UART download mode).",
                remediation="Burn ENABLE_SECURITY_DOWNLOAD (or DIS_DOWNLOAD_MODE) before shipping production devices.",
            )
        )

    # Check read/write protection on any XTS_AES key blocks
    used_key_slots = 0
    for key_num in range(6):
        purpose_key = f"KEY_PURPOSE_{key_num}"
        block_key = f"BLOCK_KEY{key_num}"
        purpose = str(_efuse_val(fuses, purpose_key) or "").upper()
        if purpose and purpose != "USER":
            used_key_slots += 1
        if "XTS_AES" in purpose:
            block = _efuse_entry(fuses, block_key)
            if block.get("readable") is not False:
                findings.append(
                    Finding(
                        rule_id="FC205",
                        severity="ERROR",
                        source=source,
                        message=f"{block_key} ({purpose}) is still readable (read-protection eFuse not burned).",
                        remediation=f"Burn read-protection for {block_key} so software cannot dump the flash encryption key.",
                    )
                )
            if block.get("writeable") is not False:
                findings.append(
                    Finding(
                        rule_id="FC206",
                        severity="ERROR",
                        source=source,
                        message=f"{block_key} ({purpose}) is still writeable (write-protection eFuse not burned).",
                        remediation=f"Burn write-protection for {block_key} so additional bits cannot corrupt the key.",
                    )
                )

    if not _truthy_fuse(_efuse_val(fuses, "SECURE_BOOT_AGGRESSIVE_REVOKE")):
        findings.append(
            Finding(
                rule_id="FC207",
                severity="WARN",
                source=source,
                message="eFuse SECURE_BOOT_AGGRESSIVE_REVOKE is not burned.",
                remediation="Consider burning SECURE_BOOT_AGGRESSIVE_REVOKE=1 when using multiple Secure Boot v2 key digests so mismatched slots are revoked immediately.",
            )
        )

    revoked_slots = [
        idx
        for idx in range(3)
        if _truthy_fuse(_efuse_val(fuses, f"SECURE_BOOT_KEY_REVOKE{idx}"))
    ]
    if len(revoked_slots) == 3:
        findings.append(
            Finding(
                rule_id="FC208",
                severity="ERROR",
                source=source,
                message="All 3 Secure Boot v2 digest slots (SECURE_BOOT_KEY_REVOKE0..2) are revoked.",
                remediation="No valid Secure Boot v2 key digest slots remain; this unit cannot verify future signed images.",
            )
        )

    if used_key_slots == 6:
        findings.append(
            Finding(
                rule_id="FC209",
                severity="WARN",
                source=source,
                message="All 6 key blocks (KEY_PURPOSE_0..5) are allocated (no spare block left).",
                remediation="No unused eFuse key blocks remain for future Secure Boot digest or key rotation.",
            )
        )

    return findings
