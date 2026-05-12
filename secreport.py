#!/usr/bin/env python3
"""
SecReport - Professional Penetration Test Report Generator
Author: Ozan Ismail Colhak
"""

import argparse
import json
import sys
import datetime
from utils.banner import print_banner, ok, info, warn, fail
from modules.parser    import load_and_process, generate_sample
from modules.cvss      import calculate_cvss, parse_vector_string
from modules.stats     import calculate_stats
from modules.html_report import generate_html

def main():
    print_banner()

    parser = argparse.ArgumentParser(
        description="SecReport — Professional Pentest Report Generator",
        formatter_class=argparse.RawTextHelpFormatter
    )
    subparsers = parser.add_subparsers(dest="command")

    # ── report komutu ──────────────────────────────────────────────────────
    rep = subparsers.add_parser("report", help="Generate report from findings JSON")
    rep.add_argument("-i", "--input",   required=True, help="Findings JSON file")
    rep.add_argument("-o", "--output",  default="report.html", help="Output HTML file (default: report.html)")
    rep.add_argument("--company",       default="Target Organization", help="Client company name")
    rep.add_argument("--assessor",      default="Security Team",       help="Assessor name or team")
    rep.add_argument("--scope",         default="Web Application",     help="Assessment scope (comma-separated)")
    rep.add_argument("--start",         default="N/A",                 help="Assessment start date (YYYY-MM-DD)")
    rep.add_argument("--end",           default="N/A",                 help="Assessment end date (YYYY-MM-DD)")
    rep.add_argument("--version",       default="1.0",                 help="Report version")
    rep.add_argument("--no-confidential", action="store_true",         help="Remove confidential watermark")

    # ── cvss komutu ────────────────────────────────────────────────────────
    cvss_p = subparsers.add_parser("cvss", help="Calculate CVSS 3.1 score from vector")
    cvss_p.add_argument("vector", help="CVSS vector string, e.g. AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

    # ── sample komutu ──────────────────────────────────────────────────────
    smp = subparsers.add_parser("sample", help="Generate sample findings JSON template")
    smp.add_argument("-o", "--output", default="sample_findings.json", help="Output file")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    # ── CVSS hesaplama ─────────────────────────────────────────────────────
    if args.command == "cvss":
        from utils.banner import section
        section("CVSS 3.1 Calculator")
        vector_str = args.vector
        if not vector_str.startswith("CVSS:"):
            vector_str = "CVSS:3.1/" + vector_str
        vector_dict = parse_vector_string(vector_str)
        result = calculate_cvss(vector_dict)

        print(f"\n  Vector  : {result['vector_string']}")
        print(f"  Score   : {result['color']}{result['score']}{chr(27)}[0m / 10.0")
        print(f"  Severity: {result['color']}{result['severity']}{chr(27)}[0m")
        print(f"  Impact  : {result['impact']}")
        print(f"  Exploit : {result['exploitability']}\n")
        return

    # ── Sample üretimi ─────────────────────────────────────────────────────
    if args.command == "sample":
        generate_sample(args.output)
        info(f"Edit the file and run: python3 secreport.py report -i {args.output} -o report.html")
        return

    # ── Rapor üretimi ──────────────────────────────────────────────────────
    if args.command == "report":
        meta = {
            "company":      args.company,
            "assessor":     args.assessor,
            "scope":        args.scope,
            "start_date":   args.start,
            "end_date":     args.end,
            "version":      args.version,
            "confidential": not args.no_confidential,
        }

        try:
            findings = load_and_process(args.input)
        except FileNotFoundError:
            fail(f"Input file not found: {args.input}")
            sys.exit(1)
        except Exception as e:
            fail(f"Error loading findings: {e}")
            sys.exit(1)

        if not findings:
            warn("No valid findings to report.")
            sys.exit(1)

        stats = calculate_stats(findings)

        from utils.banner import section
        section("Report Statistics")
        print(f"  Total     : {stats['total']}")
        print(f"  Critical  : \033[91m{stats['CRITICAL']}\033[0m")
        print(f"  High      : \033[91m{stats['HIGH']}\033[0m")
        print(f"  Medium    : \033[93m{stats['MEDIUM']}\033[0m")
        print(f"  Low       : \033[92m{stats['LOW']}\033[0m")
        print(f"  Avg CVSS  : {stats['avg_cvss']}")

        output = args.output
        if not output.endswith(".html"):
            output += ".html"

        generate_html(meta, findings, stats, output)
        ok(f"Done! Open in browser: {output}")

if __name__ == "__main__":
    main()
