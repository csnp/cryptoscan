# Configuration

This page describes the `.cryptoscan.yaml` configuration file and the inline comments that suppress findings in source code; for installation and a first scan, start with the [README](../README.md).

## Configuration file

Create a `.cryptoscan.yaml` in your project root to configure default behavior:

```yaml
# .cryptoscan.yaml - CryptoScan configuration
ignore:
  patterns:
    - CERT-SELFSIGNED-001   # Known dev certificates
    - RSA-001               # Legacy auth, migration tracked in JIRA-123
  categories:
    - Library Import        # Don't report import statements
  files:
    - "vendor/*"
    - "testdata/*"

failOn: high              # Exit non-zero on HIGH or CRITICAL findings
minSeverity: low          # Report LOW and above
baseline: baseline.json   # Only report new findings vs baseline
```

Without `--config`, CryptoScan looks for `.cryptoscan.yaml`, `.cryptoscan.yml`,
`cryptoscan.yaml` or `cryptoscan.yml` in the scan target (the working directory
when the target is a repository URL), then in each directory above it, and
applies the first file it finds. Every text, JSON and SARIF report
names the file it applied, says whether it was found above the scan target, and
counts what each setting removed:

```
  Config file applied: /home/dev/project/.cryptoscan.yaml
    (found in the scan target)
    ignore.patterns removed 3 findings (2 high, 1 low)
  Scan without it: cryptoscan scan . --no-config
```

JSON output carries the same information in a `config` object, and SARIF output in
`runs[0].invocations`. When the file removed findings and none are left, the text
report says so in place of "No cryptographic findings detected". With `--fail-on`,
and with `cryptoscan gate`, a file found this way cannot pass the run by removing
findings or raising the threshold: when its `ignore.patterns`, `ignore.categories`
or `minSeverity` removed a finding at or above the threshold that no baseline
accepts, the run exits 1 and names the file and the remedy; a `failOn` in it sets
`gate`'s threshold only when it is lower than high; a file passed with `--config`
keeps the normal exit code ([exit codes](commands.md#exit-codes)). In a pipeline,
name the file: `cryptoscan gate . --config .cryptoscan.yaml`. An auto-detected
file that is not valid YAML is not applied, and a warning naming it is printed to
stderr; with `--fail-on`, and with `gate`, the run stops with an error naming it
instead. Pass `--no-config` to ignore config files and use only command-line options.

| Key | Same as | Values |
|-----|---------|--------|
| `ignore.patterns` | `--ignore` | Pattern IDs; a trailing `*` matches a family, such as `RSA-*` |
| `ignore.categories` | `--ignore-category` | Category names, such as `Certificate` or `Library Import` |
| `ignore.files` | `--exclude` | File and directory patterns, as in `"*_test.py"`, `vendor/*` or `src/**/*.pb.go`, where `**` stands for any number of directories, including none. A pattern that starts with `*` or `[` goes in quotes; a name that holds wildcard characters, such as `"[id].js"`, can be listed as it is |
| `failOn` | `--fail-on` | info, low, medium, high, critical |
| `minSeverity` | `--min-severity` | info, low, medium, high, critical |
| `format` | `--format` | text, json, csv, sarif, cbom |
| `baseline` | `--baseline` | Path to a baseline JSON file; a relative path is resolved from the config file's directory |

A flag set on the command line to something other than its default takes precedence over the same key in the file. The three `ignore` lists are added to any `--ignore`, `--ignore-category` and `--exclude` values rather than replaced by them.

`gate` prints text, json and sarif, and `pqc` prints text and json. If the file names another format from the table, they print text. On the command line, such a `--format` value stops them with an error. `cbom` prints a CBOM for every format in the table. A value that is not in the table stops the run with an error.

When `--config` is not given, CryptoScan looks for `.cryptoscan.yaml`, `.cryptoscan.yml`, `cryptoscan.yaml` or `cryptoscan.yml` in the scan target's directory and then in each parent directory. For a Git URL it starts from the current directory.

Before 1.5.0, a malformed file that was found automatically is ignored without a message, while the same file passed with `--config` stops the scan with an error. With an earlier release, run once with `--config .cryptoscan.yaml` to confirm your rules are active. From 1.5.0, the scan prints `Warning: config file <path> could not be parsed and was not applied: <error>` on standard error and runs without the file. From 1.6.0, a run with `--fail-on`, or with `cryptoscan gate`, stops instead with `Error: config file <path> could not be parsed: <error>`.

## Inline suppression

Use inline comments to suppress findings that are intentional or not applicable:

```go
// Suppress all findings on this line
key := rsa.GenerateKey(rand.Reader, 2048) // cryptoscan:ignore

// Suppress only RSA findings (ECDSA would still be reported)
import "crypto/rsa" // cryptoscan:ignore RSA-001

// Suppress an entire pattern family
legacyAuth() // cryptoscan:ignore CERT-*

// Suppress the next line
// cryptoscan:ignore-next-line
legacyKey := oldCrypto.NewKey()
```

Supported directives:
- `cryptoscan:ignore`: Ignore all findings on this line, and only this line
- `cryptoscan:ignore RSA-001`: Ignore specific pattern ID
- `cryptoscan:ignore RSA-*`: Ignore pattern family (wildcard)
- `cryptoscan:ignore-next-line`: Ignore finding on the following line
- `crypto-scan:ignore`: Alternative format
- `noscan`: Quick ignore all

To ignore a pattern or category across the whole project, use the `ignore` keys above or the flags in [CI/CD integration](ci.md#suppressing-known-issues).
