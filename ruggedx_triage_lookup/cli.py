# SPDX-License-Identifier: Apache-2.0
"""ruggedx-lookup: a scanner's report on one side, ruggedx Triage's existing verdict on the other."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .core import RANK, TARGET_HELP, Answer, Client, LookupProblem, clean_text, load_key, parse_target
from .reports import combine, describe, target_in

MAX_REPORT = 100 * 1024 * 1024
MAX_TARGETS = 50


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ruggedx-lookup",
        description="Shows ruggedx Triage's existing verdict beside a skill or MCP scanner's result. "
        "It sends the item's public name and version to ruggedx.si, never a file or a local path.",
        epilog="Exit codes: 0 done; 1 the --fail-on verdict was reached; 2 it could not run; "
        "3 something was not checked and --fail-if-unchecked was given.",
    )
    p.add_argument("report", nargs="?", help="the scanner's JSON or SARIF report, or - for standard input (optional)")
    p.add_argument("-t", "--target", action="append", default=[], metavar="NAME", help=f"what was scanned: {TARGET_HELP}; repeat for more")
    p.add_argument("--from-report", action="store_true", help="take the public name from the report, when it has one")
    p.add_argument("-o", "--output", metavar="FILE", help="write the scanner's report with the lookup added")
    p.add_argument("--json", action="store_true", help="print that combined report instead of text")
    p.add_argument("--fail-on", choices=["malicious", "suspicious"], help="exit 1 at this verdict or worse")
    p.add_argument("--fail-if-unchecked", action="store_true", help="exit 3 when an item is not checked")
    p.add_argument("--dry-run", action="store_true", help="show what would be sent, and send nothing")
    p.add_argument("--timeout", type=float, default=10, metavar="SECONDS", help="for each lookup, 1 to 60 (default 10)")
    p.add_argument("--key-file", metavar="FILE", help="the key's file, readable only by you (else RUGGEDX_API_KEY, else ~/.config/ruggedx/triage-key)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _read(path: str):
    try:
        if path == "-":
            data = sys.stdin.buffer.read(MAX_REPORT + 1)
        else:
            with open(path, "rb") as f:
                data = f.read(MAX_REPORT + 1)
    except OSError as e:
        raise LookupProblem(f"The report could not be read ({e.strerror}).") from None
    if len(data) > MAX_REPORT:
        raise LookupProblem("The report is larger than 100 MB.")
    try:
        return json.loads(data)
    except (ValueError, RecursionError):
        raise LookupProblem("The report is not JSON. Ask the scanner for its JSON or SARIF format.") from None


def _text(scanner, answers: list[Answer]) -> str:
    out = []
    if scanner:
        out += [f"{scanner[0]} (its own result, unchanged)", f"  {scanner[1]}", ""]
    out.append("ruggedx Triage (a separate lookup of an earlier scan)")
    for a in answers:
        out += [f"  {a.word}: {a.item.label}", f"    {a.message}"]
        if a.summary:
            out.append(f"    Summary: {a.summary}")
        if a.scanned:
            out.append(f"    Scanned on {a.scanned}.")
        if a.item.note:
            out.append(f"    {a.item.note}")
        out.append(f"    More: {a.item.page}")
    return "\n".join(out)


def main(argv: list[str] | None = None, client: Client | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return _run(args, client)
    except LookupProblem as e:
        print(f"ruggedx-lookup: {clean_text(e, 600)}", file=sys.stderr)
        return 2


def _run(args, client: Client | None) -> int:
    if not 1 <= args.timeout <= 60:
        raise LookupProblem("--timeout must be from 1 to 60 seconds.")
    if args.report is None and (args.output or args.json or args.from_report):
        raise LookupProblem("--output, --json and --from-report need a scanner's report.")
    report = _read(args.report) if args.report is not None else None
    scanner = describe(report) if args.report is not None else None
    if args.output and args.report != "-" and os.path.exists(args.output) and os.path.samefile(args.output, args.report):
        raise LookupProblem("--output must not be the scanner's own report.")
    targets = list(args.target)
    if args.from_report:
        found = target_in(report)
        if found is None:
            raise LookupProblem("The report does not give a public name. Add --target.")
        targets.append(found)
    if not targets:
        raise LookupProblem(f"Add --target with the public name of what was scanned: {TARGET_HELP}.")
    items = list(dict.fromkeys(parse_target(t) for t in targets))
    if len(items) > MAX_TARGETS:
        raise LookupProblem(f"At most {MAX_TARGETS} targets in one run.")
    if args.dry_run:
        print("Would be sent to https://ruggedx.si, with your key (nothing was sent):")
        for i in items:
            print("  " + json.dumps(i.query()))
        return 0
    client = client or Client(load_key(args.key_file), args.timeout)
    answers = [client.lookup(i) for i in items]
    if args.output or args.json:
        merged = json.dumps(combine(report, answers), indent=2) + "\n"
        if args.output:
            try:
                with open(args.output, "w", encoding="utf-8") as f:
                    f.write(merged)
            except OSError as e:
                raise LookupProblem(f"The combined report could not be written ({e.strerror}).") from None
    text = merged.rstrip("\n") if args.json else _text(scanner, answers)
    try:
        print(text)
    except UnicodeEncodeError:
        print(text.encode("ascii", "replace").decode())
    if args.fail_on and any(RANK.get(a.verdict or "", 0) >= RANK[args.fail_on] for a in answers):
        return 1
    if args.fail_if_unchecked and any(a.verdict is None for a in answers):
        return 3
    return 0
