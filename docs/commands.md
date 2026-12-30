# Command reference

This page lists every CryptoScan command and flag, the exit codes, and what each output format contains; for installation and a first scan, start with the [README](../README.md).

## Commands

| Command | What it does |
|---------|--------------|
| `cryptoscan scan <path or URL>` | Scan a directory or repository for cryptographic usage |
| `cryptoscan cbom <path or URL>` | Write a CycloneDX 1.6 Cryptographic Bill of Materials (equivalent to scan --format cbom) |
| `cryptoscan gate <path or URL>` | Fail a build when findings reach a severity (equivalent to scan --fail-on high) |
| `cryptoscan pqc <path or URL>` | Show post-quantum readiness: PQC and hybrid usage found, quantum-vulnerable usage, and the QRAMM Dimension 1 levels |
| `cryptoscan patterns list` | List every detection pattern, or those in one category or at one quantum risk |
| `cryptoscan patterns search <term>` | List the detection patterns that mention a term or whose expression matches it |
| `cryptoscan version` | Print version information |
| `cryptoscan completion <shell>` | Generate the autocompletion script for the specified shell |
| `cryptoscan help [command]` | Help about any command |

The shell is one of `bash`, `fish`, `powershell` and `zsh`, and `--no-descriptions` disables completion descriptions. The flags of `cbom`, `gate`, `pqc` and `patterns` are listed after the exit codes below.

## Scan flags

```
cryptoscan scan <path or URL> [flags]
```

The path is required. It is a local directory, a file, or a Git URL to scan; use `.` for the current directory. A Git URL is cloned into a temporary directory that is removed when the scan ends, so the report gives each path relative to the repository root, as in `src/app.py`. The `.git` directory the clone creates is not scanned, even with `--include-skipped`, and is not counted among the directories the scan leaves out. To give the clone a user name and password, see [Private repository URLs](#private-repository-urls).

The descriptions below are the ones `cryptoscan scan --help` prints.

| Flag | Description |
|------|-------------|
| `-f, --format string` | Output format: text, json, csv, sarif, cbom (default "text") |
| `-o, --output string` | Output file (default: stdout). A report written inside the scanned folder is read by later scans like any other file |
| `-i, --include string` | File patterns to include (comma-separated), by the rules of `--exclude`: a file name (`*.go`), a directory with everything in it (`src/*`), or a path from the scan root (`cmd/**/*.go`). The one difference: a pattern with a wildcard and no directory in it (`*.js`, `**/*.js`) matches file names only |
| `-e, --exclude string` | File and directory patterns to exclude (comma-separated): a pattern without `/` matches a name at any depth (`vendor`, `*_test.go`), a pattern ending in `/*` or `/**` skips that directory and everything in it (`vendor/*`), and any other pattern, or one that starts with `./`, is matched against the path from the scan root (`src/*.pb.go`, `./setup.py`, `./vendor/*`). In place of a directory, `**` stands for any number of directories, including none (`src/**/*.pb.go`) |
| `-d, --max-depth int` | Maximum directory depth (0 = unlimited): 1 scans only the files directly in the target, 2 adds the files in its subdirectories, and so on |
| `-g, --group-by string` | Group the text report by: file |
| `-c, --context int` | Lines of source to show before and after each finding, in text and JSON output (default 3) |
| `-p, --progress` | Show scan progress: the number of files scanned so far, updated in place (text output on a terminal) |
| `--stream` | Show findings as they are discovered, up to the first 200 matches (default true) |
| `--min-severity string` | Minimum severity to report: info, low, medium, high, critical (default "info") |
| `--include-imports` | Include library import findings (normally suppressed as low-value) |
| `--include-quantum-safe` | Include the SHA-2 and AES findings left out by default, which the report classes as PARTIAL |
| `--include-narrative` | Include algorithms named in prose, log messages, documentation and config keys |
| `--include-skipped` | Scan the directories left out by default, such as `.git`, `node_modules`, `vendor`, `dist`, `build`, `examples` and `testdata` |
| `--include-docs` | Scan the documentation and text files left out by default, such as `README.md` and the files in `docs`, and report the findings withheld because the file or folder is named as documentation, such as `api-docs` |
| `-v, --verbose` | Show all findings including imports, the SHA-2 and AES findings left out by default, and narrative mentions |
| `--no-color` | Disable colored output |
| `--pretty` | Pretty print JSON output |
| `-h, --help` | help for scan |

CI/CD flags:

| Flag | Description |
|------|-------------|
| `--ignore string` | Pattern IDs to ignore (comma-separated, e.g., "RSA-001,CERT-*") |
| `--ignore-category string` | Categories to ignore (comma-separated, e.g., "Certificate,Library Import") |
| `--fail-on string` | Exit non-zero if findings at this severity or higher (info, low, medium, high, critical), if any file or directory could not be read or analyzed, or if a config file found without --config removed a finding at this severity or higher. When neither this flag nor failOn in the config file is set, the scan exits 1 when any finding is CRITICAL |
| `--baseline string` | Baseline JSON file - only report new findings |
| `--config string` | Config file path (default: auto-detect .cryptoscan.yaml) |
| `--no-config` | Do not read a config file; use only command-line options |

How these flags are used in a pipeline is in [CI/CD integration](ci.md). The `.cryptoscan.yaml` keys that set the same values are in [Configuration](configuration.md).

## Private repository URLs

`scan`, `cbom`, `gate` and `pqc` clone a repository URL with `git`, and there are two ways to give the clone a credential that keep it off the command line.

- A git credential helper set up for the host, such as one your operating system or your Git hosting service provides. The clone runs `git` with your git configuration, so git asks that helper for the credential, and the URL needs no user name or password in it.
- The environment variables `CRYPTOSCAN_GIT_USERNAME` and `CRYPTOSCAN_GIT_PASSWORD`, set to the user name and to the password or access token, for a URL that starts with `https://`. In a CI job, set them from the job's secrets:

  ```yaml
  - name: Scan a private repository
    run: cryptoscan scan https://git.example.com/team/app.git
    env:
      CRYPTOSCAN_GIT_USERNAME: ${{ secrets.GIT_USERNAME }}
      CRYPTOSCAN_GIT_PASSWORD: ${{ secrets.GIT_PASSWORD }}
  ```

  When `CRYPTOSCAN_GIT_PASSWORD` is set, CryptoScan gives git a credential helper that reads the two values from the environment, so neither value is on the command line of `cryptoscan`, of `git` or of the helper, or in the clone's `.git/config`. git offers the password only to the host and port in the URL, so a redirect to another one does not receive it, and the credential helpers in your git configuration are not run for the clone, so they neither supply a credential nor save this one. For a URL that starts with `http://`, the variables are not used, so the password is not sent over a connection that is not encrypted. They are also not used when the URL's host is anything other than a host name made of ASCII letters, digits, dots and dashes, or an IPv6 address in brackets with no zone, such as `[2001:db8::1]`, either one with or without a port number. The host is part of the name of the git setting for the helper, and a character such as `=` in it would change which setting git reads.

A user name and password written into the URL itself are on the command line of `cryptoscan` and of the `git clone` it runs, where other users of the machine can read them in the process list while the scan runs. git also writes the URL, with them, into the `.git/config` file of the temporary clone, which stays on disk if the scan is stopped before it removes the clone. The JSON report's `scanTarget`, a CBOM's `metadata.component` and the text and `pqc` reports name the repository without them.

## Exit codes

| Code | When |
|------|------|
| `0` | The scan finished and none of the cases listed for `1` applies. |
| `1` | Without `--fail-on`: at least one CRITICAL finding. With `--fail-on <severity>`: at least one finding at that severity or higher, a file or directory that could not be read or analyzed, or a config file found without `--config` that removed a finding at that severity or higher. Also any error, such as a missing path, a baseline file that cannot be read or, with `--fail-on`, a config file found without `--config` that does not parse. |

By default the scan exits 1 on any CRITICAL finding and 0 otherwise. `--fail-on` replaces that default, and a `failOn` key in `.cryptoscan.yaml` does the same when the flag is not given. Findings removed by `--baseline`, `--ignore` or `--ignore-category` do not count.

With `--fail-on`, and with `cryptoscan gate`, a config file found without `--config` cannot pass the run by removing findings or raising the threshold. When its `ignore.patterns`, `ignore.categories` or `minSeverity` removed a finding at or above the threshold that no baseline accepts, the run exits 1 and prints `cryptoscan: exit code 1: a config file found without --config removed N findings at or above <severity>: <path>. Pass --config <path> to apply it and keep the normal exit code, or --no-config to use only command-line options.` on stderr; a `failOn` in such a file sets `gate`'s threshold only when it is lower than high. When the file does not parse, the run stops before anything is scanned, with `Error: config file <path> could not be parsed: <error>`. Findings a baseline accepts, findings suppressed by inline `cryptoscan:ignore` comments, paths kept out by `ignore.files` and findings removed by `--ignore` or `--ignore-category` do not count. A file passed with `--config` keeps the exit code described above, and so does a scan whose threshold is a `failOn` in the file rather than `--fail-on`. The logic is the `exitCode` and `gateExitCode` functions in `internal/cli/scan.go`.

Before 1.5.0, an invalid `--fail-on` value is accepted silently (see the 1.4.0 known limitations in [CHANGELOG.md](../CHANGELOG.md)), so in a pipeline that runs an earlier release, check the spelling of the severity. From 1.5.0, an unknown value is rejected before anything is scanned, with `Error: unknown --fail-on "hihg" (valid: info, low, medium, high, critical)` and exit code 1.

```
cryptoscan cbom [path or URL] [flags]

Writes a CycloneDX 1.6 Cryptographic Bill of Materials (equivalent to
scan --format cbom). Prints only the CBOM JSON. Exits 0 whatever it finds;
non-zero only when the scan or the write fails. To fail a build on findings,
use cryptoscan gate.

Flags:
  -o, --output string           Output file (default: stdout). A report written inside the scanned folder is read by later scans like any other file
  -i, --include string          File patterns to include (comma-separated), by the rules of --exclude: a file name (*.go), a directory with everything in it (src/*), or a path from the scan root (cmd/**/*.go). The one difference: a pattern with a wildcard and no directory in it (*.js, **/*.js) matches file names only
  -e, --exclude string          File and directory patterns to exclude (comma-separated): a pattern without / matches a name at any depth (vendor, *_test.go), a pattern ending in /* or /** skips that directory and everything in it (vendor/*), and any other pattern, or one that starts with ./, is matched against the path from the scan root (src/*.pb.go, ./setup.py, ./vendor/*). In place of a directory, ** stands for any number of directories, including none (src/**/*.pb.go)
      --ignore string           Pattern IDs to ignore (comma-separated, e.g., "RSA-001,CERT-*")
      --ignore-category string  Categories to ignore (e.g., "Certificate,Library Import")
      --config string           Config file path (default: auto-detect .cryptoscan.yaml)
      --include-skipped         Scan the directories left out by default, such as .git, node_modules, vendor, dist, build, examples and testdata
      --include-docs            Scan the documentation and text files left out by default, such as README.md and the files in docs, and report the findings withheld because the file or folder is named as documentation, such as api-docs
```

A CBOM is named after the folder that was scanned, so scan the project's own folder: `cryptoscan cbom src` writes a CBOM for `src`.

```
cryptoscan gate [path or URL] [flags]

Fails a build when findings reach a severity (equivalent to
scan --fail-on high). Prints the report and exits 1 when any finding is at or
above --fail-on. The default is high: scan on its own fails only on CRITICAL,
which lets HIGH findings such as RSA-2048 key generation through.

Flags:
      --fail-on string          Exit 1 if findings at this severity or higher (default "high")
      --baseline string         Baseline JSON file - only report new findings
  -f, --format string           Output format: text, json, sarif (default "text")
  -e, --exclude string          File and directory patterns to exclude (comma-separated): a pattern without / matches a name at any depth (vendor, *_test.go), a pattern ending in /* or /** skips that directory and everything in it (vendor/*), and any other pattern, or one that starts with ./, is matched against the path from the scan root (src/*.pb.go, ./setup.py, ./vendor/*). In place of a directory, ** stands for any number of directories, including none (src/**/*.pb.go)
      --ignore string           Pattern IDs to ignore (comma-separated, e.g., "RSA-001,CERT-*")
      --ignore-category string  Categories to ignore (e.g., "Certificate,Library Import")
      --config string           Config file path (default: auto-detect .cryptoscan.yaml)
      --no-config               Do not read a config file; use only command-line options
      --include-skipped         Scan the directories left out by default, such as .git, node_modules, vendor, dist, build, examples and testdata
      --include-docs            Scan the documentation and text files left out by default, such as README.md and the files in docs, and report the findings withheld because the file or folder is named as documentation, such as api-docs
      --no-color                Disable colored output
```

```
cryptoscan pqc [path or URL] [flags]

Shows post-quantum readiness: the post-quantum algorithms found (ML-KEM,
ML-DSA, SLH-DSA, FN-DSA, XMSS, LMS, library imports) with up to three
file:line locations each, the hybrid constructions found, the
quantum-vulnerable algorithms with a count each, then the migration score and
the QRAMM Dimension 1 practice levels. The SHA-2 and AES findings that scan
leaves out by default are always included. Exits 0 whatever it finds; non-zero only when the scan fails. To
fail a build on findings, use cryptoscan gate.

Flags:
  -f, --format string           Output format: text, json (default "text")
  -i, --include string          File patterns to include (comma-separated), by the rules of --exclude: a file name (*.go), a directory with everything in it (src/*), or a path from the scan root (cmd/**/*.go). The one difference: a pattern with a wildcard and no directory in it (*.js, **/*.js) matches file names only
  -e, --exclude string          File and directory patterns to exclude (comma-separated): a pattern without / matches a name at any depth (vendor, *_test.go), a pattern ending in /* or /** skips that directory and everything in it (vendor/*), and any other pattern, or one that starts with ./, is matched against the path from the scan root (src/*.pb.go, ./setup.py, ./vendor/*). In place of a directory, ** stands for any number of directories, including none (src/**/*.pb.go)
      --ignore string           Pattern IDs to ignore (comma-separated, e.g., "RSA-001,CERT-*")
      --config string           Config file path (default: auto-detect .cryptoscan.yaml)
      --include-skipped         Scan the directories left out by default, such as .git, node_modules, vendor, dist, build, examples and testdata
      --include-docs            Scan the documentation and text files left out by default, such as README.md and the files in docs, and report the findings withheld because the file or folder is named as documentation, such as api-docs
      --no-color                Disable colored output
```

```
cryptoscan patterns list [flags]
cryptoscan patterns search <term> [flags]

Lists the detection patterns a scan matches against the lines of the files
it reads, from the scanner's own pattern definitions, without scanning
anything: one line per pattern with its ID, severity, quantum risk, category
and name, in the order the scanner checks them. search keeps the patterns
whose ID, name, category, algorithm or description contains the term,
ignoring case, and those whose regular expression matches the term. The ID
is the one --ignore accepts, and the category the one --ignore-category
accepts. --format json adds each pattern's description, remediation,
references, tags and regular expression. Exits 0 when nothing matches.

Flags:
      --category string   Show only patterns in this category (e.g., "Certificate")
  -f, --format string     Output format: text, json (default "text")
      --quantum string    Show only patterns at this quantum risk: vulnerable, partial, safe, unknown
```

## Common workflows

```bash
# Focus on high-priority issues only
cryptoscan scan . --min-severity high

# Scan and group findings by file for review
cryptoscan scan . --group-by file

# Scan only specific file types
cryptoscan scan . --include "*.go,*.py,*.java,*.js,*.ts"

# Scan one directory, or one type of file at any depth in it
cryptoscan scan . --include "src/*"
cryptoscan scan . --include "src/**/*.py"

# Exclude vendor and test directories
cryptoscan scan . --exclude "vendor/*,node_modules/*,*_test.go"

# Count critical findings in JSON output
cryptoscan scan . --min-severity critical --format json | jq '.findings | length'
```

## Output formats

```bash
# Human-readable text (default)
cryptoscan scan .

# JSON for automation and integration
cryptoscan scan . --format json --output findings.json

# CSV for spreadsheet analysis
cryptoscan scan . --format csv --output findings.csv

# SARIF for GitHub Code Scanning
cryptoscan scan . --format sarif --output results.sarif

# CBOM (Cryptographic Bill of Materials) for compliance
cryptoscan scan . --format cbom --output crypto-bom.json
```

In JSON, each finding has its severity twice: `severity` is a number, 0 (INFO), 1 (LOW), 2 (MEDIUM), 3 (HIGH) or 4 (CRITICAL), and `severityName` is the name. The name is new since 1.5.0.

### SARIF (Static Analysis Results Interchange Format)

SARIF output integrates with GitHub Code Scanning, VS Code SARIF Viewer, and other security tools.

What `cryptoscan scan . --format sarif --pretty` wrote in `crypto-samples/`, built from the v1.4.0 tag on 2026-10-16, trimmed (the `...` lines mark elided output):

```json
{
  "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "CryptoScan",
          ...
          "informationUri": "https://qramm.org",
          "rules": [
            ...
```

### CBOM (Cryptographic Bill of Materials)

**What is CBOM?** Just as an SBOM (Software Bill of Materials) inventories your software dependencies, a CBOM inventories all cryptographic algorithms, keys, and certificates in your systems. It answers: "What cryptography are we using, where, and is it quantum-safe?"

Every field the CBOM output writes, the code that sets it, and how the output lines up with the NTIA SBOM minimum elements are listed in [docs/cbom-fields.md](cbom-fields.md).

CryptoScan writes the CBOM as a CycloneDX 1.6 document, with each algorithm as a `cryptographic-asset` component and each place it was found as an evidence occurrence.

**What it is used for:**
- **Compliance**: Required by emerging regulations (OMB M-23-02, NIST guidelines) for federal contractors and regulated industries
- **Visibility**: Single source of truth for all cryptographic assets across your organization
- **Migration Planning**: Identifies exactly what needs to change for post-quantum readiness
- **Audit Trail**: Documented evidence of cryptographic posture for security assessments

What `cryptoscan scan . --format cbom --pretty` wrote in `crypto-samples/`, built from the source after the v1.5.0 tag on 2026-12-26, trimmed (the `...` lines mark elided output). Releases 1.1.0 to 1.5.0 write the migration readiness score in `component` and have no `properties`:

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:56d703d6-d7c5-4129-963c-361ad1b0af9b",
  "version": 1,
  "metadata": {
    ...
    "component": {
      "type": "application",
      "bom-ref": "scan-target",
      "name": "crypto-samples"
    },
    "properties": [
      {
        "name": "cryptoscan:migrationReadiness:score",
        "value": "37.5"
      },
      {
        "name": "cryptoscan:migrationReadiness:level",
        "value": "CRITICAL"
      }
    ]
  },
  "components": [
    {
      "type": "cryptographic-asset",
      "bom-ref": "crypto-md5-0",
      "name": "MD5",
      "description": "MD5 detected. MD5 is cryptographically broken with practical collision attacks.",
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "hash"
        }
      },
      "evidence": {
        "occurrences": [
          {
            "location": "CryptoSamples.java",
            "line": 96,
            "symbol": "MessageDigest md = MessageDigest.getInstance(\"MD5"
          },
          ...
```
