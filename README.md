# Detection-as-Code CI/CD Pipeline

Treats security detection rules as code: written in the open [Sigma](https://sigmahq.io)
format, version-controlled, linted and tested automatically in GitHub Actions
before being "deployed." Modeled on the detection-as-code workflow described in
[RunReveal's CI/CD guide](https://blog.runreveal.com/runreveal-detection-cicd-guide/),
rebuilt on open Sigma rules and a small Python engine instead of a paid backend.

## Why this exists

Security teams increasingly manage detections the way engineers manage code:
reviewed in pull requests, tested against sample data, and deployed through a
pipeline — instead of hand-edited directly in a SIEM. This project reproduces
that workflow end-to-end, testably, with no paid tool required.

## Structure

```
detections/
  sigma/
    ssh/brute_force_login.yml
    cicd/curl_pipe_shell.yml
    aws/iam_privilege_escalation.yml
  samples/                       # one "malicious" and one "clean" event per rule
engine/sigma_engine.py           # parses and evaluates Sigma rules
detectctl.py                     # CLI: lint / test / sync --dry-run
run_tests.py                     # runs the whole test matrix, used locally and in CI
.github/
  detection-tests.json           # declares which sample should (not) trigger which rule
  workflows/validate.yml         # runs on every pull request
  workflows/deploy.yml           # runs on merge to main
```

## The three detections

| Rule | What it catches | Why it matters |
|---|---|---|
| `ssh/brute_force_login.yml` | 5+ failed SSH logins from one source | Classic credential-stuffing precursor |
| `cicd/curl_pipe_shell.yml` | A pipeline step piping a downloaded script into `bash`/`sh` | Real supply-chain technique (malicious installers, compromised Actions) |
| `aws/iam_privilege_escalation.yml` | A user attaching an `AdministratorAccess` policy | Common cloud privilege-escalation pattern |

## Run it locally

```
pip install -r requirements.txt

# Lint every rule's syntax and structure
python detectctl.py lint detections/sigma

# Test one rule against one sample event (exit 1 = matched, 0 = no match)
python detectctl.py test -f detections/sigma/cicd/curl_pipe_shell.yml \
                          -i detections/samples/cicd_curl_pipe_malicious.json

# Run the full declared test matrix
python run_tests.py

# Validate the whole rule set is ready to "deploy"
python detectctl.py sync --dry-run -d detections/sigma
```

## How the CI pipeline works

- **`validate.yml`** runs on every pull request: lints all rules, runs every
  case in `detection-tests.json`, and does a dry-run sync. A broken rule or a
  rule that stops matching its sample data fails the PR, the same way a broken
  unit test would.
- **`deploy.yml`** runs on merge to `main`: re-validates, then "deploys" (prints
  what would be published — see limits below).

## Adding a new detection

1. Write a new rule under `detections/sigma/<category>/`.
2. Add a malicious and a clean sample event under `detections/samples/`.
3. Add both cases to `.github/detection-tests.json`.
4. Open a pull request — the workflow lints and tests it automatically.

## What's simulated vs. real

- The Sigma rules, their YAML structure, and the fields/techniques they detect
  are real and follow the format used by [SigmaHQ](https://github.com/SigmaHQ/sigma).
- `engine/sigma_engine.py` implements a practical subset of Sigma (selections,
  `and`/`or`/`not`, wildcards, and field modifiers like `|contains` and `|gte`) —
  not the full specification (no correlation rules, no all field modifiers).
- `deploy.yml`'s "deploy" step only validates and prints the rule set, since
  this project has no real SIEM backend to publish to. In production, this
  step would call [`sigma-cli`](https://github.com/SigmaHQ/sigma-cli) /
  [pySigma](https://github.com/SigmaHQ/pySigma) to convert each rule into the
  target SIEM's query language, or call that SIEM's API directly.
