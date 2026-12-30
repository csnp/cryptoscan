# CI/CD integration

This page shows how to run CryptoScan in GitHub Actions, GitLab CI and a pre-commit hook, and how to fail a build only on new findings; for installation and a first scan, start with the [README](../README.md).

CryptoScan supports CI use with ignore rules, baseline comparison, and configurable exit codes. Defaults for all of these can live in a `.cryptoscan.yaml` file, described in [Configuration](configuration.md).

## Baseline workflow

Use baselines to track progress and only fail on **new** issues:

```bash
# 1. Generate initial baseline (stores current known issues)
cryptoscan scan . --exclude baseline.json --format json --output baseline.json

# 2. In CI, compare against baseline - only new issues cause failure
cryptoscan scan . --exclude baseline.json --baseline baseline.json --fail-on high

# 3. After fixing issues, regenerate baseline
cryptoscan scan . --exclude baseline.json --format json --output baseline.json
```

The baseline quotes the lines it lists. A scan that reads it, for example when it was written with `--pretty`, finds them again. `--exclude baseline.json` keeps it out of the scan.

A baseline is portable across checkouts: each reviewed finding is matched on its path inside the scanned tree, its pattern and the text of its line, so the same baseline works on a CI runner that checks the repository out at a different path, and a line added above a reviewed finding does not make it new.

The pattern is the finding's `patternId`. A baseline written by a release whose findings have no `patternId` still matches, because the pattern is then read from the finding's `id`.

## Exit code control

Control when CI fails based on finding severity:

```bash
# Fail on any HIGH or CRITICAL findings
cryptoscan scan . --fail-on high

# Fail only on CRITICAL findings (most permissive)
cryptoscan scan . --fail-on critical

# Fail on MEDIUM and above (stricter)
cryptoscan scan . --fail-on medium
```

With `--fail-on` set, and with `cryptoscan gate`, the run also exits 1 when a
file could not be analyzed, because its findings may be incomplete. Such a file
is one that could not be read, as when its permissions do not allow it, one
whose analysis stopped on an internal error, or a `package.json` that could not
be decoded. A directory that could not be listed counts too, since nothing in it
was scanned. The text summary names up to ten of them and counts the rest. JSON
lists them all under `unanalyzedFiles`, and SARIF as errors in the run's
`invocations[].toolExecutionNotifications`. When no finding fails the run,
stderr says what did, as in
`cryptoscan: exit code 1: 1 file could not be analyzed.`
To leave out a file or a directory that cannot be read, pass its path, as seen
from the scanned directory, to `--exclude`, or list it under `ignore.files` in
a config file that you name with `--config`. For a single file, pass its name.
`--exclude` takes a list with commas: in a path that holds a comma, or a space
at either end, write `?` for that character. With neither `--fail-on` nor a
`failOn` key in the config file, none of this changes the exit code of
`cryptoscan scan`.

When the target is a single file, or a pipe as in `cryptoscan gate /dev/stdin`,
nothing else is checked. A target that is not searched because of what it holds,
a compiled program or minified code, therefore counts as not analyzed and makes
these runs exit 1. So does a file that CryptoScan leaves out for its name, such
as `README.md`, `logo.png` or `yarn.lock`
([the full list](how-it-works.md#files-that-are-not-scanned)).

A step that runs `gate` on each changed file has to leave such files out: list
their names under `ignore.files`, as in `"*.md"` with the quotes, in a config
file that you name with `--config`, or run `gate` on the directory, where they
do not change the exit code. For a single file, a pattern is matched against
the name alone, without its directory. `--include-docs` scans documentation and
text files as the target too.

No rule on names applies to a pipe, or to a file on standard input: neither the
names above nor the patterns in `--include`, `--exclude` and `ignore.files`.
What comes in that way has no file name, so CryptoScan cannot tell its language:
a mention of an algorithm in a comment can count as code, and a dependency
manifest is not read as one. A pipe that holds nothing passes, since there is
nothing in it to report. Set `pipefail` where another command writes the
source, so that the step fails when that command does:

```bash
set -o pipefail
git show HEAD:app.py | cryptoscan gate /dev/stdin
```

With `--fail-on` set, and with `cryptoscan gate`, the run also exits 1 when a
config file found without `--config`
([where CryptoScan looks for one](configuration.md#configuration-file))
removed a finding at or above the threshold through `ignore.patterns`,
`ignore.categories` or `minSeverity`. Such a report shows what the file's
rules let through, not that nothing was found, and stderr carries
`cryptoscan: exit code 1: a config file found without --config removed N findings at or above <severity>: <path>. Pass --config <path> to apply it and keep the normal exit code, or --no-config to use only command-line options.`
A finding the baseline accepts does not count, so a baseline workflow with no
new finding keeps exit 0. A file passed with `--config` keeps the normal exit
code, and the text report still says what it removed. A `failOn` in the file
is not `--fail-on`, so a scan that takes its threshold from the file is not
failed this way, and `gate` takes a `failOn` from a found file only when it is
lower than high. With `--fail-on` set, and with `gate`, a config file found
without `--config` that does not parse stops the run with an error naming it;
a scan without `--fail-on` prints a warning and runs without the file. To keep
a found file in force in a pipeline, name it:
`cryptoscan gate . --config .cryptoscan.yaml`.

A file in the scanned directory that is skipped because it looks minified or
generated, such as `app.min.js`, or because it is a dependency manifest the
scanner has no reader for, such as `build.gradle` or `Pipfile`, is named in the
text summary (up to ten files, with a count of the rest). For the other formats,
and for a report that `--output` writes, the same list goes to stderr. JSON
output also carries it under `skippedFiles`. It does not change the exit code,
with or without `--fail-on`. A named pipe, a socket or a device in the scanned
directory is not opened, and is named in the same list.

No file is left out because it looks like a CryptoScan report: `gate`, `scan`,
`cbom` and `pqc` read a saved report like any other file. A report quotes the
code it lists, so a scan that reads one finds that code again. To keep saved
reports out of your scans, write them outside the scanned folder or pass their
paths to `--exclude`, as the commands on this page do. When `--output` names a
file that is already there, the scan reads that file too before the new report
replaces it, and a note on stderr says so.

Output that you save with `tee` belongs outside the scanned folder as well: the
scan can read the file while it grows, and finds there what it has just printed.

Some directories inside the scan target are not scanned by default, such as
`.git`, `node_modules`, `vendor`, `dist`, `build`, `examples` and `testdata`
([the full list](how-it-works.md#directories-left-out-by-default)).
When they hold files, the text summary says how many, as in
`3 files in 3 directories were not scanned (default rules: examples, fixtures, testdata). Scan them with --include-skipped.`,
the other formats print it on stderr, and SARIF output also carries it in
the run's `invocations[].toolConfigurationNotifications`. JSON
output carries the counts, the rules that matched and the directories under
`skipped`. They do not change the exit code. Pass `--include-skipped` to scan
them.

The files that a scan of a directory leaves out for their names are counted in
the same places, as in
`3 files were not scanned because of their kind (documentation or text: 1, binary file: 1, lock file: 1).`,
and JSON output carries the counts under `skippedKinds`. The code in `docs`,
`doc`, `documentation` and `wiki` folders is among them, for `gate` too, and the
report names these folders, as in
`Of the documentation or text files, 3 are in documentation folders: docs (2), src/wiki (1).`
None of this changes the exit code. Pass `--include-docs` to scan documentation
and text files: `gate` then fails on a weak cipher in `docs/app.py`, while a page such as
`docs/guide.md` is rated MEDIUM at most. That includes a private key in a page,
which `gate` passes unless you add `--fail-on medium`.
[Which files count as pages](how-it-works.md#files-that-are-not-scanned)
is listed there.

When a scan reads no file, every format says
`Nothing was checked: no files were scanned under <target>`: the text report in
its summary, the others on stderr, above the counts that explain it. For a
directory, that does not change the exit code either. JSON output carries the
number of files read under `filesScanned`.

Without `--fail-on`, the scan exits 1 on any CRITICAL finding. The full table is in [Exit codes](commands.md#exit-codes).

## Suppressing known issues

```bash
# Ignore specific pattern IDs
cryptoscan scan . --ignore "RSA-001,CERT-SELFSIGNED-001"

# Ignore entire categories
cryptoscan scan . --ignore-category "Certificate,Library Import"

# Combine with baseline for maximum flexibility
cryptoscan scan . --ignore "RSA-*" --exclude baseline.json --baseline baseline.json --fail-on high
```

To suppress a single line in source code instead, use an inline comment, described in [Configuration](configuration.md#inline-suppression).

## GitHub Actions with SARIF

```yaml
# .github/workflows/crypto-scan.yml
name: Cryptographic Security Scan

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  crypto-scan:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - name: Set up Go
        uses: actions/setup-go@v5
        with:
          go-version: '1.21'

      - name: Install CryptoScan
        run: go install github.com/csnp/cryptoscan/cmd/cryptoscan@latest

      - name: Run Scan
        run: |
          # Add --no-config when the gate must depend only on the options written here,
          # so a .cryptoscan.yaml in the pull request or above the checkout cannot change it.
          # Use baseline if it exists, fail on new HIGH+ findings
          if [ -f baseline.json ]; then
            cryptoscan scan . --exclude baseline.json,results.sarif --baseline baseline.json --fail-on high --format sarif --output results.sarif
          else
            cryptoscan scan . --exclude results.sarif --fail-on critical --format sarif --output results.sarif
          fi

      - name: Upload SARIF to GitHub Security
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: results.sarif
```

Each SARIF result's `ruleId` is the ID of the pattern that found it, such as `MD5-001`, or `DEP-` followed by the library name for a crypto library in a dependency manifest, such as `DEP-crypto-js`. GitHub code scanning therefore groups results by pattern, and a line added above a result does not change its `ruleId`. A rule's description, help text and default level are its pattern's, and each result keeps its own `level`. A result whose finding's description is not its rule's adds that description to its message, and a result whose finding's remediation is not its rule's help text adds `Remediation:` and that remediation, so the result for the removed root's own certificate carries the action for each kind of file that holds it. The finding's own ID, which adds where the finding is, such as `MD5-001-96-8` for a match on line 96, is in the result's `properties.findingId`, the same ID the JSON report gives the finding. The results carry no `partialFingerprints`.

## GitLab CI

```yaml
crypto-scan:
  stage: security
  image: golang:1.21
  script:
    - go install github.com/csnp/cryptoscan/cmd/cryptoscan@latest
    - cryptoscan scan . --exclude baseline.json,crypto-findings.json --baseline baseline.json --fail-on high --format json --output crypto-findings.json
  artifacts:
    paths:
      - crypto-findings.json
  allow_failure: false
```

The JSON output does not follow GitLab's SAST report schema, so the file is kept as a job artifact rather than declared as a `sast` report.

## Pre-commit hook

```bash
#!/bin/bash
# .git/hooks/pre-commit

if command -v cryptoscan &> /dev/null; then
    # Scans the whole working tree, not only staged files; fails on critical
    cryptoscan scan . --fail-on critical --min-severity high
    if [ $? -ne 0 ]; then
        echo "Critical cryptographic issues found. Commit blocked."
        exit 1
    fi
fi
```
