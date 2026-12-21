#!/usr/bin/env python3
"""
detectctl: a small CLI for testing and validating Sigma detections in CI,
modeled on the detection-as-code workflow (lint -> test -> dry-run sync)
described at https://blog.runreveal.com/runreveal-detection-cicd-guide/
but built on open Sigma rules instead of a paid backend.

Commands:
  detectctl.py lint <dir>
  detectctl.py test -f <rule.yml> -i <sample.json>   # exit 1 = matched, 0 = no match
  detectctl.py sync --dry-run -d <dir>
"""
import argparse
import json
import sys
from pathlib import Path

from engine.sigma_engine import lint_dir, load_rule, matches


def cmd_lint(args):
    errors = lint_dir(args.directory)
    rule_count = len(list(Path(args.directory).rglob("*.yml")))
    if errors:
        for e in errors:
            print(f"ERROR: {e}")
        print(f"\nLint failed: {len(errors)} error(s) in {rule_count} rule(s).")
        return 1
    print(f"Lint passed: {rule_count} rule(s) OK in {args.directory}")
    return 0


def cmd_test(args):
    rule = load_rule(args.file)
    with open(args.input) as f:
        event = json.load(f)
    matched = matches(rule, event)
    print(f"Rule: {rule['title']}")
    print(f"Sample: {args.input}")
    print("Result: MATCHED" if matched else "Result: no match")
    return 1 if matched else 0  # mirrors the guide's exit-code convention


def cmd_sync(args):
    rules = sorted(Path(args.directory).rglob("*.yml"))
    errors = lint_dir(args.directory)
    if errors:
        for e in errors:
            print(f"ERROR: {e}")
        print("\nDry run FAILED: fix lint errors before deploying.")
        return 1
    print(f"Dry run OK — {len(rules)} rule(s) would be deployed from {args.directory}:")
    for r in rules:
        rule = load_rule(r)
        print(f"  [{rule.get('level', 'unknown'):8}] {rule['title']}  ({r})")
    if not args.dry_run:
        print("\n(--dry-run not set: in a real backend this would publish the rules now.)")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p_lint = sub.add_parser("lint", help="validate rule syntax and required fields")
    p_lint.add_argument("directory")
    p_lint.set_defaults(func=cmd_lint)

    p_test = sub.add_parser("test", help="run one rule against one sample event")
    p_test.add_argument("-f", "--file", required=True, dest="file")
    p_test.add_argument("-i", "--input", required=True, dest="input")
    p_test.set_defaults(func=cmd_test)

    p_sync = sub.add_parser("sync", help="validate the whole rule set is ready to deploy")
    p_sync.add_argument("-d", "--directory", required=True, dest="directory")
    p_sync.add_argument("--dry-run", action="store_true")
    p_sync.set_defaults(func=cmd_sync)

    args = parser.parse_args()
    try:
        sys.exit(args.func(args))
    except Exception as e:
        print(f"ERROR: {e}")
        sys.exit(2)


if __name__ == "__main__":
    main()
