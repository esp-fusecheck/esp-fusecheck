"""Locate the config files of an ESP-IDF project directory."""

from __future__ import annotations

from pathlib import Path

from .rules import parse_sdkconfig


class DiscoveryError(Exception):
    """The project's files could not be located safely."""


def find_sdkconfig(project: Path) -> Path:
    """Return the generated sdkconfig. Defaults files are deliberately not merged."""
    if not project.is_dir():
        raise DiscoveryError(f"project directory not found: {project}")
    sdkconfig = project / "sdkconfig"
    if sdkconfig.is_file():
        return sdkconfig
    defaults = project / "sdkconfig.defaults"
    if defaults.is_file():
        raise DiscoveryError(
            f"no generated sdkconfig in {project}. Run 'idf.py reconfigure', "
            f"or check the defaults alone with --sdkconfig {defaults}"
        )
    raise DiscoveryError(f"no sdkconfig found in {project}")


def find_partitions(project: Path, sdkconfig: Path) -> Path | None:
    """Return the custom partition CSV named by sdkconfig, or None if it uses none."""
    cfg = parse_sdkconfig(sdkconfig)
    name = cfg.get("CONFIG_PARTITION_TABLE_CUSTOM_FILENAME")
    if cfg.get("CONFIG_PARTITION_TABLE_CUSTOM") != "y" or not name:
        return None
    path = project / name
    # The name comes from a repo file and bad rows are echoed, so stay inside the project.
    if not path.resolve().is_relative_to(project.resolve()):
        raise DiscoveryError(
            f"partition table '{name}' is outside {project}; pass it with --partitions"
        )
    if not path.is_file():
        raise DiscoveryError(f"partition table named in sdkconfig not found: {path}")
    return path
