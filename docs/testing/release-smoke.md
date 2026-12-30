# Release smoke test: cryptoscan

Manual pre-release walkthrough. Run this before every tag push. Record the
actual output, not a summary. CryptoScan is a Go CLI, so build the
CI-equivalent binary rather than a plain `go build`: the release injects the
version, and a plain build carries the `dev` default, which hides every
version-provenance defect.

## 1. Build the artifact the release will ship

```bash
go build -ldflags "-X main.version=<version being released>" -o /tmp/cryptoscan ./cmd/cryptoscan
/tmp/cryptoscan version
```

- [ ] `go build ./...` succeeds.
- [ ] `go test -race ./...` passes.
- [ ] `go vet ./...` is clean.
- [ ] `cryptoscan version` prints the version being released, not `dev`.
- [ ] `main.version` is a `var`, not a `const` (a `const` silently ignores `-X`).

## 2. Detection: operational crypto is reported

Every line below must produce at least one finding. Each one reported zero
findings at some point in the tool's history, because a noise filter matched a
substring elsewhere on the line.

```bash
d=$(mktemp -d)
printf 'a.md5(b)\n'                                    > $d/a.py
printf 'return hashlib.md5(data).hexdigest()\n'        > $d/b.py
printf 'cipher = md5(b"a")\n'                          > $d/c.py
printf 'block, err := des.NewCipher(key)\n'            > $d/d.go
printf "const x = crypto.createHash('md5')\n"          > $d/e.js
printf 'const rc4 = CryptoJS.RC4.encrypt(data, key)\n' > $d/f.js
printf 'Cipher cipher = Cipher.getInstance("RC4");\n'  > $d/g.java
/tmp/cryptoscan scan $d --format json | python3 -c 'import sys,json;print(len(json.load(sys.stdin)["findings"]),"findings")'
```

- [ ] At least 7 findings (one per file). Zero for any file is a release blocker.
- [ ] Scan the repo's own `crypto-samples/` tree: the DES, 3DES and MD5 calls
      in `crypto_samples.go` are reported.

## 3. Detection: mentions in text are withheld, visibly and recoverably

- [ ] A log line (`log.Printf("falling back to md5")`) produces no finding.
- [ ] The summary states how many mentions were withheld.
- [ ] `--include-narrative` brings them back.
- [ ] Detected key material is never withheld, even inside a comment.

What a scan leaves out because of a file's name is counted, and
`--include-docs` brings documentation back:

```bash
e=$(mktemp -d); mkdir $e/api-docs $e/docs
printf 'print("hello")\n'                        > $e/app.py
printf '# A made-up project\n'                   > $e/README.md
printf '{}\n'                                    > $e/flake.lock
printf 'return hashlib.md5(data).hexdigest()\n'  > $e/api-docs/sign.py
printf 'return hashlib.md5(data).hexdigest()\n'  > $e/docs/sign.py
/tmp/cryptoscan scan $e
/tmp/cryptoscan scan $e --include-docs
```

- [ ] The first report has no finding. It counts 3 files not scanned because of
      their kind (documentation or text: 2, lock file: 1), says that 1 of them
      is in a documentation folder, docs, and counts 1 finding withheld
      because the file or folder is named as documentation.
- [ ] `/tmp/cryptoscan scan $e --format sarif 2>/dev/null` has a note that
      1 finding was withheld.
- [ ] The second report shows the MD5 finding in `api-docs/sign.py` and the one
      in `docs/sign.py`, both CRITICAL, and counts the lock file only.

## 4. Suppression comments

```bash
printf 'import hashlib\nA=hashlib.sha1(b"1")  # cryptoscan:ignore\nB=hashlib.sha1(b"2")\nC=hashlib.sha1(b"3")\n' > $d/ig.py
```

- [ ] Findings are reported on lines 3 and 4 only. Line 2 is suppressed and no
      other line is affected by it.
- [ ] `# cryptoscan:ignore-next-line` suppresses the following line.
- [ ] `cryptoscan:ignore RSA-001` suppresses only that pattern.

## 5. Every output surface agrees

```bash
for f in json sarif cbom; do /tmp/cryptoscan scan $d --format $f; done
```

- [ ] JSON `tool.version`, SARIF `runs[0].tool.driver.version` and
      `.semanticVersion`, and CBOM `metadata.tools[0].version` all equal the
      output of `cryptoscan version`.
- [ ] The CBOM validates against the official CycloneDX 1.6 schema, fetched
      from the CycloneDX specification repository, not against the tool's own
      tests. Resolve the `jsf-0.82` and `spdx` `$ref`s and validate with
      python `jsonschema`.
- [ ] SARIF result locations point at real files.

## 6. Determinism

```bash
for i in 1 2 3; do
  /tmp/cryptoscan scan crypto-samples --format json \
    | python3 -c 'import sys,json;d=json.load(sys.stdin);print([(f["file"],f["line"],f["id"]) for f in d["findings"]])' \
    | shasum -a 256
done
```

- [ ] All three hashes match. Finding order must not vary between runs of an
      unchanged tree, or CI diffs and CBOMs are not reproducible.

## 7. Output and exit codes

- [ ] Piped (non-TTY) output contains no ANSI escape sequences.
- [ ] `--no-color` output contains no ANSI escape sequences and no emoji.
- [ ] `--help` lists every flag, and every flag it lists actually parses.
- [ ] An invalid `--format` value is rejected with a clear message and a
      non-zero exit code, rather than silently falling back to text.
- [ ] Exit codes match what `--fail-on` documents.

A file that is already at the `--output` path is scanned like any other file,
and the report then replaces it:

```bash
o=$(mktemp -d)
printf 'import hashlib\nhashlib.md5(b"a")\n' > $o/app.py
/tmp/cryptoscan scan $o --format json --output $o/findings.json; echo "exit $?"
printf 'import hashlib\nhashlib.sha1(b"a")\n' > $o/findings.json
/tmp/cryptoscan scan $o --format json --output $o/findings.json; echo "exit $?"
```

- [ ] The first run says nothing about `findings.json`. The second says once, on
      stderr, that the file already existed, that it was scanned like any other
      file, and that this run's report has replaced it.
- [ ] After the second run `findings.json` holds that run's report, which lists
      the SHA-1 call with `findings.json` as its file.
- [ ] Each way that the note names, followed as printed, ends without the note
      and with the first run's findings.
- [ ] The same with `cbom $o --output $o/findings.json` in place of both scans:
      the SHA-1 call is in the CBOM, located in `findings.json`.

## 8. Findings read well

For each finding in a real scan, check all five:

- [ ] It names the file and line.
- [ ] It says what specifically is wrong.
- [ ] The remediation is a concrete action, not general advice.
- [ ] Severity is coherent against the other findings on the same file.
- [ ] A non-developer security manager would understand what to do.

## 9. Security and hygiene

- [ ] No secrets in committed files.
- [ ] `.env` and credential files are gitignored and excluded.
- [ ] `npx hackmyagent secure --ci` reports no CRITICAL or HIGH findings, or
      each one is a documented and verified false positive.

## 10. Release archives, checksums and the Homebrew formula

This writes the same set of files as the release job, built with the Go on
this machine, and publishes nothing: `--snapshot` skips the publish and
announce steps. It needs GoReleaser 2 and Ruby.

```bash
goreleaser release --snapshot --clean
(cd dist && shasum -a 256 -c checksums.txt)
ruby -c dist/homebrew/Formula/cryptoscan.rb
sed -n -e 's|^ *url ".*/\(.*\)"$|\1|p' -e 's|^ *sha256 "\(.*\)"$|\1|p' dist/homebrew/Formula/cryptoscan.rb |
  paste - - | while read -r name sum; do grep -F -x "$sum  $name" dist/checksums.txt; done
```

- [ ] `dist/` holds six archives: tar.gz for Linux and macOS and zip for
      Windows, each for amd64 and arm64.
- [ ] `checksums.txt` names those six and the four deb and rpm packages, and
      `shasum` prints `OK` for each of the ten.
- [ ] `ruby -c` prints `Syntax OK`.
- [ ] The last command prints four lines, one for each macOS and Linux
      archive. The checksum the formula pins is then the one in
      `checksums.txt`.

Unpack the archive for this machine and run it with no Go on `PATH`. The
example names the archive for a Mac with Apple silicon.

```bash
a=$(mktemp -d)
tar -xzf dist/cryptoscan_*_darwin_arm64.tar.gz -C $a
env PATH=/usr/bin:/bin $a/cryptoscan version
env PATH=/usr/bin:/bin $a/cryptoscan scan crypto-samples
```

- [ ] The version is the one in the archive's name.
- [ ] The scan reports findings and exits 1, because some are CRITICAL.

## Result

- Version:
- Date:
- Tester:
- Verdict: PASS / FAIL
- Notes:
