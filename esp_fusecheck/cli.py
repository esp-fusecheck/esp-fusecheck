"""Command-line interface for esp-fusecheck."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .discover import DiscoveryError, find_partitions, find_sdkconfig
from .rule_catalog import RULES
from .rules import (
    Finding,
    check_efuse_json,
    check_partitions,
    check_sdkconfig,
    parse_sdkconfig,
)
from .sarif import to_sarif


def _format_text(findings: list[Finding]) -> str:
    if not findings:
        return "PASS: No pre-flight security issues found."
    lines: list[str] = []
    for f in findings:
        lines.append(f"[{f.severity}] {f.rule_id} ({f.source}): {f.message}")
        lines.append(f"  Fix: {f.remediation}")
    errors = sum(1 for f in findings if f.severity == "ERROR")
    warns = sum(1 for f in findings if f.severity == "WARN")
    lines.append("")
    lines.append(f"Summary: {errors} error(s), {warns} warning(s).")
    return "\n".join(lines)


def _md_cell(text: str) -> str:
    # Sources and messages can carry text from repo files; keep it inert in the table.
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    for char in "\\`*_[]|":
        text = text.replace(char, "\\" + char)
    return " ".join(text.split())


def _format_markdown(findings: list[Finding], ignored: list[str]) -> str:
    lines = ["## esp-fusecheck", ""]
    if not findings:
        lines.append("✅ **PASS:** no pre-flight security issues found.")
    else:
        errors = sum(1 for f in findings if f.severity == "ERROR")
        warns = sum(1 for f in findings if f.severity == "WARN")
        lines.append(f"**{errors} error(s), {warns} warning(s)**")
        lines.append("")
        lines.append("| Severity | Rule | Source | Finding | Fix |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in findings:
            cells = (f.severity, f.rule_id, f.source, f.message, f.remediation)
            lines.append("| " + " | ".join(_md_cell(v) for v in cells) + " |")
    if ignored:
        lines.append("")
        lines.append(f"Ignored {len(ignored)} finding(s): {', '.join(sorted(set(ignored)))}")
    return "\n".join(lines)


def _format_rules(fmt: str) -> str:
    if fmt == "markdown":
        rows = [f"| {rule_id} | {severity} | {summary.replace('_', chr(92) + '_')} |" for rule_id, severity, summary in RULES]
        return "\n".join(["| Rule | Severity | Summary |", "| --- | --- | --- |", *rows])
    return "\n".join(f"{rule_id}  {severity:<5}  {summary}" for rule_id, severity, summary in RULES)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="esp-fusecheck",
        description="Pre-flight linter for ESP32-C3 Secure Boot v2, Flash Encryption, and eFuse configs.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    check_p = sub.add_parser("check", help="Run pre-flight checks on ESP-IDF config files.")
    source = check_p.add_mutually_exclusive_group(required=True)
    source.add_argument("--sdkconfig", type=Path, help="Path to sdkconfig or sdkconfig.defaults")
    source.add_argument(
        "--project",
        type=Path,
        help="ESP-IDF project directory: uses its generated sdkconfig and custom partition CSV",
    )
    check_p.add_argument("--partitions", type=Path, help="Optional path to partitions.csv")
    check_p.add_argument("--efuse", type=Path, help="Optional path to espefuse.py summary --format json")
    check_p.add_argument("--strict", action="store_true", help="Exit non-zero on warnings as well as errors")
    check_p.add_argument("--format", choices=["text", "json", "sarif", "markdown"], default="text", help="Output format")
    check_p.add_argument(
        "--output", type=Path, help="Write the --format output to this file and print text to stdout"
    )
    check_p.add_argument(
        "--summary-file", type=Path, help="Also append a Markdown report to this file"
    )
    check_p.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="RULE_ID[,RULE_ID]",
        help="Suppress findings by rule ID (repeatable or comma-separated)",
    )
    list_p = sub.add_parser("list-rules", help="List rule IDs, severities, and summaries.")
    list_p.add_argument("--format", choices=["text", "markdown"], default="text", help="Output format")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "list-rules":
        print(_format_rules(args.format))
        return 0

    if args.command == "check":
        if args.project:
            try:
                args.sdkconfig = find_sdkconfig(args.project)
                if not args.partitions:
                    args.partitions = find_partitions(args.project, args.sdkconfig)
            except DiscoveryError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2
            used = [str(p) for p in (args.sdkconfig, args.partitions) if p]
            print(f"Note: checking {', '.join(used)}", file=sys.stderr)

        if not args.sdkconfig.is_file():
            print(f"Error: sdkconfig file not found: {args.sdkconfig}", file=sys.stderr)
            return 2

        cfg = parse_sdkconfig(args.sdkconfig)
        findings: list[Finding] = check_sdkconfig(cfg, source=str(args.sdkconfig))

        if args.partitions:
            if not args.partitions.is_file():
                print(f"Error: partitions file not found: {args.partitions}", file=sys.stderr)
                return 2
            findings.extend(check_partitions(args.partitions, cfg=cfg))

        if args.efuse:
            if not args.efuse.is_file():
                print(f"Error: efuse JSON file not found: {args.efuse}", file=sys.stderr)
                return 2
            try:
                findings.extend(check_efuse_json(args.efuse))
            except (OSError, ValueError) as exc:
                print(f"Error: could not read efuse JSON {args.efuse}: {exc}", file=sys.stderr)
                return 2

        ignore = {r.strip().upper() for value in args.ignore for r in value.split(",") if r.strip()}
        suppressed = [f.rule_id for f in findings if f.rule_id in ignore]
        findings = [f for f in findings if f.rule_id not in ignore]
        if suppressed:
            print(
                f"Note: ignored {len(suppressed)} finding(s): {', '.join(sorted(set(suppressed)))}",
                file=sys.stderr,
            )

        if args.format == "json":
            payload = {
                "version": __version__,
                "findings": [f.to_dict() for f in findings],
                "errors": sum(1 for f in findings if f.severity == "ERROR"),
                "warnings": sum(1 for f in findings if f.severity == "WARN"),
            }
            report = json.dumps(payload, indent=2)
        elif args.format == "sarif":
            report = json.dumps(to_sarif(findings), indent=2)
        elif args.format == "markdown":
            report = _format_markdown(findings, suppressed)
        else:
            report = _format_text(findings)

        if args.output:
            try:
                args.output.write_text(report + "\n", encoding="utf-8")
            except OSError as exc:
                print(f"Error: could not write {args.output}: {exc}", file=sys.stderr)
                return 2
            print(_format_text(findings))
        else:
            print(report)

        if args.summary_file:
            # A summary is a convenience: failing to write it must not change the result.
            try:
                with args.summary_file.open("a", encoding="utf-8") as handle:
                    handle.write(_format_markdown(findings, suppressed) + "\n")
            except OSError as exc:
                print(f"Warning: could not write summary {args.summary_file}: {exc}", file=sys.stderr)

        has_error = any(f.severity == "ERROR" for f in findings)
        has_warn = any(f.severity == "WARN" for f in findings)
        if has_error or (args.strict and has_warn):
            return 1
        return 0

    return 0
