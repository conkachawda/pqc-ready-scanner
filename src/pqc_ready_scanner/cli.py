"""Command-line interface: scan codebases, stub-check TLS endpoints."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict

from .scanner import scan_path
from .scoring import score_findings
from .tls_check import classify_tls, inspect_tls


def _cmd_scan(args: argparse.Namespace) -> int:
    findings = scan_path(args.path)
    scored = score_findings(findings, args.sensitivity, args.retention_years)
    if args.format == "json":
        payload = [
            {
                **asdict(s.finding),
                "exposure_score": s.score,
                "exposure_band": s.band,
                "rationale": s.rationale,
            }
            for s in scored
        ]
        print(json.dumps(payload, indent=2))
        return 0
    if not scored:
        print("No findings. (Pattern scan only — absence of findings is not proof of PQC readiness.)")
        return 0
    print(f"{len(scored)} finding(s), highest exposure first:\n")
    for s in scored:
        f = s.finding
        print(f"[{s.band.upper()} {s.score}/100] {f.file}:{f.line} {f.rule_id} {f.algorithm}")
        print(f"  {f.context}")
        print(f"  -> {f.recommendation}\n")
    return 0


def _cmd_tls(args: argparse.Namespace) -> int:
    obs = inspect_tls(args.host, args.port)
    assessment = classify_tls(obs)
    if args.format == "json":
        print(json.dumps({**asdict(obs), "band": assessment.band, "findings": list(assessment.findings)}, indent=2))
        return 0
    print(f"{obs.host}:{obs.port} protocol={obs.protocol} cipher={obs.cipher} band={assessment.band}")
    for finding in assessment.findings:
        print(f"  - {finding}")
    print("Note: v0.1 stub — certificate key algorithm and PQC group detection are pending.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pqc-ready-scanner")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a codebase directory or file")
    scan.add_argument("path")
    scan.add_argument("--format", choices=("text", "json"), default="text")
    scan.add_argument("--sensitivity", type=int, default=3, help="data sensitivity 1-5")
    scan.add_argument("--retention-years", type=float, default=5.0)
    scan.set_defaults(func=_cmd_scan)

    tls = sub.add_parser("tls", help="stub-check a TLS endpoint you own or may test")
    tls.add_argument("host")
    tls.add_argument("--port", type=int, default=443)
    tls.add_argument("--format", choices=("text", "json"), default="text")
    tls.set_defaults(func=_cmd_tls)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
