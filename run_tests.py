#!/usr/bin/env python3
"""Runs every case in .github/detection-tests.json and reports pass/fail,
the same check the GitHub Actions validate.yml workflow runs on every PR."""
import json
import subprocess
import sys

with open(".github/detection-tests.json") as f:
    cases = json.load(f)

failures = 0
for case in cases:
    result = subprocess.run(
        [sys.executable, "detectctl.py", "test", "-f", case["detection_file"], "-i", case["input_file"]],
        capture_output=True, text=True,
    )
    ok = result.returncode == case["expected_exit_code"]
    status = "PASS" if ok else "FAIL"
    failures += not ok
    print(f"[{status}] {case['detection_file']} + {case['input_file'].split('/')[-1]} "
          f"(expected {case['expected_exit_code']}, got {result.returncode})")

print(f"\n{len(cases) - failures}/{len(cases)} tests passed.")
sys.exit(1 if failures else 0)
