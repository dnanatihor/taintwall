"""Command line: `taintwall proxy` and `taintwall check`."""

import argparse
import asyncio
import sys

from taintwall.detectors import detect
from taintwall.mcp_proxy import parse_upstream, run_proxy
from taintwall.policy import load_policy


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="taintwall")
    commands = parser.add_subparsers(dest="command", required=True)

    proxy = commands.add_parser("proxy", help="Run the stdio MCP proxy")
    proxy.add_argument("--config", required=True)
    proxy.add_argument("--principal", required=True)
    proxy.add_argument("--upstream", action="append", required=True)
    proxy.add_argument("--seed", type=int, default=None)

    check = commands.add_parser("check", help="Scan one string with the detectors")
    check.add_argument("--config", required=True)
    check.add_argument("--zone", required=True)
    check.add_argument("text")

    args = parser.parse_args(argv)
    if args.command == "proxy":
        upstreams = [parse_upstream(item) for item in args.upstream]
        asyncio.run(run_proxy(args.config, args.principal, upstreams, seed=args.seed))
        return
    _check(args.config, args.zone, args.text)


def _check(config: str, zone: str, text: str) -> None:
    from pathlib import Path

    policy = load_policy(Path(config) / "policy.yaml")
    try:
        clearance = policy.zone_clearance(zone)
    except ValueError:
        sys.stderr.write("unknown zone\n")
        raise SystemExit(2) from None
    findings = detect(text)
    if not findings:
        sys.stdout.write("no findings\n")
        return
    for finding in findings:
        relation = "above-zone" if finding.label > clearance else "within-zone"
        line = f"{finding.name} {finding.label.name} {finding.start} {finding.end} {relation}\n"
        sys.stdout.write(line)


if __name__ == "__main__":
    main()
