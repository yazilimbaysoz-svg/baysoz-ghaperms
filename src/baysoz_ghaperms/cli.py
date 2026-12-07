from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, __author__, __email__
from .analyzer import analyze_path
from .report import render_json, render_text
from .sarif import to_sarif

BANNER = f"baysoz-ghaperms {__version__} — by {__author__} <{__email__}>"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="baysoz-ghaperms",
        description=(
            "Offline GitHub Actions least-privilege permissions oracle. "
            f"Built by {__author__} <{__email__}>."
        ),
        epilog=f"Built by {__author__} <{__email__}>. https://github.com/yazilimbaysoz-svg/baysoz-ghaperms",
    )
    parser.add_argument("--version", action="version", version=BANNER)
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan workflows for permission and privilege risks")
    scan.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Workflow file or directory (default: .; auto-detects .github/workflows)",
    )
    scan.add_argument(
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output format (default: text)",
    )
    scan.add_argument(
        "--output",
        "-o",
        default=None,
        help="Write report to file instead of stdout",
    )
    scan.add_argument(
        "--fail-on",
        choices=["none", "note", "warning", "error"],
        default="error",
        help="Exit non-zero when findings at or above this severity exist (default: error)",
    )
    scan.add_argument(
        "--max-findings",
        type=int,
        default=None,
        help="Limit number of findings emitted (deterministic, after sorting)",
    )
    return parser


def _should_fail(findings, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    rank = {"note": 2, "warning": 1, "error": 0}
    threshold = rank[fail_on]
    for f in findings:
        if rank.get(f.severity, 9) <= threshold:
            return True
    return False


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        target = Path(args.target)
        workflows, findings, _errors = analyze_path(target)
        if args.max_findings is not None:
            if args.max_findings < 0:
                print("baysoz-ghaperms: --max-findings must be >= 0", file=sys.stderr)
                return 2
            findings = findings[: args.max_findings]

        if args.format == "json":
            out = render_json(workflows, findings, target=str(target))
        elif args.format == "sarif":
            import json

            out = (
                json.dumps(to_sarif(findings, target=str(target)), indent=2, ensure_ascii=False)
                + "\n"
            )
        else:
            out = render_text(workflows, findings, target=str(target))

        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(out, encoding="utf-8")
        else:
            sys.stdout.write(out)

        if not workflows and not findings:
            # nothing scanned is suspicious but not a crash; treat as pass
            return 0
        return 1 if _should_fail(findings, args.fail_on) else 0

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
