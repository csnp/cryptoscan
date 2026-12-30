# Changelog

All notable changes to CryptoScan are recorded here. This project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Upgrading from 1.5

What you may notice when you come from 1.5.0, and what to do. The entries
below give the details.

- **`gate` and `scan --fail-on` with a `.cryptoscan.yaml` that you did not
  name.** The run exits 1 when that file removed a finding at or above the
  threshold, or does not parse, and `gate` does not take a `failOn` above high
  from it. Pass `--config <path>` to use the file, or `--no-config` to leave it
  out. Fix a file that does not parse.
- **More files are searched**, such as `license_check.py`. A gate can fail on a
  finding that was there before. Fix it, or accept it with a `--baseline`.
- **There are new patterns**, such as Node.js `createCipher`,
  `rejectUnauthorized: false` and OpenSSL `ECDSA_do_sign`. A gate can fail on
  them too. Fix the finding, accept it with a `--baseline`, or leave the
  pattern out with `--ignore <ID>`.
- **The names Falcon, Kyber and LMS on their own are mostly no longer
  reported.** Other software has these names too. A report can have fewer
  findings and another score. If you use one of the three algorithms, check
  that the report still lists it.
- **Each library in a manifest is listed**, where 1.5.0 listed one per manifest.
  A gate can fail on the others, also with a baseline saved by 1.5.0. Look at
  them, then save the baseline again.
- **A `package.json` list under `Dependencies`, with a capital letter, is not
  read**, as npm does not read it. A gate that failed on a library there can
  pass. If the project uses the library, write the key as `dependencies`.
- **A relative `baseline:` in a config file is read from that file's folder.**
  1.5.0 read it from the working directory. `baseline: ci/baseline.json` in
  `ci/cs.yaml` now stops with `no such file or directory`. Write
  `baseline: baseline.json`.
- **A file that cannot be read, or a `package.json` that cannot be decoded,
  fails `gate` and `scan --fail-on`.** Fix the file, or leave it out with
  `--exclude`.
- **`gate README.md` exits 1**, and so do `gate` and `scan --fail-on` on any
  other single file that is not searched because of its name. Run them on the
  folder.
- **`--exclude ./name` leaves out only that path in the scanned folder.** It
  left out every file with that name. To do that, write `--exclude name`. The
  same goes for `ignore.files` in a config file.
- **`**` in `--exclude` and `ignore.files` stands for any number of folders,
  including none.** It stood for exactly one. `src/**/*.pb.go` now also leaves
  out `src/x.pb.go` and `src/api/v1/z.pb.go`, and `**/*` leaves out every file.
  Look at the number of files in the report, and write a narrower pattern if it
  is lower than you expect.
- **`--include` takes a folder or a path.** `--include src` and
  `--include "src/*"` scanned nothing on their own, and now bring in every file
  under each folder named `src`. Write `./src` for the one at the top.
- **One file named like `sign_docs.py` is reported.** `scan` and `gate` on that
  file dropped its findings and exited 0. A HIGH or CRITICAL one now fails the
  gate. Fix it, or accept it with a `--baseline`.
- **`--max-depth` and `--context` work.** 1.5.0 ignored them. A scan with
  `--max-depth 1` reads only the files directly in the folder and can find
  less. Remove the option to search everything. A negative number is an error.
- **`--group-by` with a value other than `file`, `severity`, `category` or
  `quantum` is an error.** Correct the value or remove the option. The last
  three, and `--git-history`, have no effect, as in 1.5.0. A line on standard
  error says so. You can remove them.
- **`--ignore`, `--ignore-category` and `--min-severity` also apply to
  libraries in manifests.** A gate that failed on a library can pass. To have
  it back, take its ID or category out of the option, or lower the severity.
- **SARIF: `ruleId` is the pattern ID**, as in `RSA-001`, where it was
  `RSA-001-2-6`. Code scanning treats these as other rules, so expect alerts to
  close and open again once, and dismiss again those you had dismissed.
- **JSON: advice on a finding that needs no change is in `guidance`**, and its
  `fix` is empty. Read `guidance` too, or read `remediation`, which has the
  text in both cases.
- **JSON: `securityLevel` holds only what a standard states.**
  `quantumSecurityBits` is gone, and `classicalBits` is left out for DES, 3DES,
  ChaCha20, SHA-1 and post-quantum algorithms. A filter on these numbers can
  find nothing and gives no error. Filter on `severity` or `quantumRisk`
  instead, which every finding has.
- **JSON has new keys**, such as `severityName` and `skippedKinds`. If your
  reader stops at a key that it does not know, allow them.
- **JSON: a scan of a repository address gives each `file` from the top of the
  repository**, and has no `metadata.scanRoot`. Remove any step that cuts the
  temporary folder off the paths.
- **With `-f json`, notes about files that were not scanned go to standard
  error.** Do not join the two streams with `2>&1`.
- **A report with nothing to score shows no score**, where it showed
  `0.0% [CRITICAL]`. In JSON the level is `UNSCORED`. Read
  `migrationScore.totalCount` first: when it is 0, there is no score.
- **CBOM: `metadata.component` is the project that was scanned.** It has no
  `description`. Read the score and its level, when there is
  one, from `metadata.properties`.
- **CBOM: some components change.** A finding with a key size or a parameter set
  has its own, such as `RSA-1024` or `ML-KEM-768`. `TLS` has the `assetType`
  `protocol`. `Hardcoded Key Size` and `Post-Quantum Crypto Library` are gone.
  Compare one new CBOM with your last.
- **CBOM: `nistQuantumSecurityLevel` follows the parameter set**, where it was 1
  for every post-quantum algorithm. It is 0 for RSA and elliptic curves, and
  left out when the source names no parameter set. `classicalSecurityLevel` is
  left out for ChaCha20 and for AES without a key length. Check any rule that
  compares these numbers.

### Added

- **A finding says which parameter set or AES key length its line names.**
  JSON and SARIF findings carry it as `parameterSet`, such as `ML-KEM-1024`,
  `SLH-DSA-SHA2-128s` or `AES-256`. In a CBOM it is the component's name
  and its `parameterSetIdentifier`, so ML-KEM-768 and ML-KEM-1024 in one
  project are two components, each with its own level. A line that names no
  parameter set, or more than one, gives a finding for the family, such as
  `ML-KEM`. A comment is not read for it, so `Kyber512` with
  `# later ML-KEM-1024` after it is not given the level of ML-KEM-1024. The
  exception is a line inside a comment of several lines that has no comment
  marker of its own: it is read as code.
- **JSON findings carry `patternId`, the ID of the pattern that raised the
  finding.** It is the ID `cryptoscan patterns list` prints, such as
  `MD5-001`, or `DEP-` followed by the library name for a crypto library in a
  dependency manifest, such as `DEP-crypto-js`. A finding's `id` adds where
  the finding is: the line and the offset of the match in it, counted from 0,
  as in `MD5-001-96-8` for a match at line 96, column 9, or the manifest's
  file name, as in `DEP-crypto-js-package.json`. `--baseline` matches
  findings on `patternId` when the baseline records it, and a baseline written
  by an earlier release still matches the same findings.

- **`scan` and `gate` flag certificates whose key is a publicly compromised
  CA key, and chains anchored on a root removed from browser trust stores.**
  Two patterns in a new `Trust` category, `TRUST-COMPROMISED-KEY-001`
  (CRITICAL) and `TRUST-DISTRUSTED-ROOT-001` (HIGH), decode each PEM
  certificate block and match it by key, never by name: its public key, or
  the key its signature verifies under, is one of the eight intermediate CA
  keys reported in Mozilla Bug 2083449, or the key of emSign ECC Root CA - G3.
  Each finding shows the matched value and the listed key, a Fix chosen by
  the key's use, a Verify command that recomputes the value with openssl, and
  a link to its page under `docs/findings/`. JSON and SARIF carry `kind`,
  `matchedValue`, `valueType`, `keyUse`, `trustRule` and, for the root,
  `distrustDate`, and SARIF rules carry the page as `helpUri`. Trust findings
  are left out of the migration readiness score, the QRAMM levels and the
  CBOM components, and the score's method states how many it left out. The
  IDs are outside `CERT-*` and the category is not `Certificate`, so the
  help's certificate ignore examples leave them in place. The key table is
  generated from the committed certificates by `go generate ./pkg/patterns`.
- **A trust finding on the removed root's own certificate gives one action
  for each kind of file, and the text report lists trust findings first.** A
  rule-3 match of `TRUST-DISTRUSTED-ROOT-001` leads with "File holds emSign
  ECC Root CA - G3", and its Fix covers a file that software loads as a trust
  store or CA bundle, which needs the root removed, and a file that holds the
  certificate on purpose, which needs no change; a certificate the root
  signed keeps the chain Fix. The text report of `scan` and `gate` numbers
  trust findings from Finding #1, and the line after the scan-complete line
  gives their count and the first one's file and line. The finding page gives
  the command that keeps a bundle's trust finding in view by category, and
  the commands that record a file held on purpose as reviewed.
- **The removed-root page's Fix for a trust store or CA bundle states what
  removing the root stops.** Removing emSign ECC Root CA - G3 stops only the
  chains that end at it; cross-signed copies of the compromised intermediates
  chain to a different root, so the software that loads the file also needs
  to check revocation, or to block the six TLS keys that
  `TRUST-COMPROMISED-KEY-001` lists by SPKI hash.
- **The rule-2 Description of `TRUST-COMPROMISED-KEY-001` names the key, not
  the signer.** It says the certificate is signed under a listed key and that
  the signature identifies the key, not who held it. The rule-1 and rule-2
  Descriptions and the incident paragraph of the finding page end by saying
  that the certificate and every chain through the key need replacing,
  whether or not the software that validates the chain checks revocation.
- **A scan names the `node_modules` directories it did not enter.** Installed
  packages were left out of every scan without a word. The text report of
  `scan` now lists each `node_modules` directory the walk passed over,
  relative to the scan root, under
  `N dependency directories were not scanned, so the packages installed there are not in this report:`,
  and says that passing a package's directory to `cryptoscan scan` scans it.
  JSON output carries the list as `skippedDependencyDirs`, an empty array when
  there is none, and JSON, CSV, SARIF and CBOM output print it on stderr. A
  `node_modules` directory inside another one is not reached, so it is not
  listed.
- **`gate` takes `--exclude`.** `-e, --exclude` leaves files and directories
  out of the run by the rules it has in `scan`, as in
  `cryptoscan gate . --exclude "vendor/*,*_test.go"`. `gate` was the one
  command that scans without this flag. The help of `cbom` and `pqc` now gives
  the rules for the patterns too. In the text report, the lines that count
  withheld findings now say that `--include-narrative`, which shows them, is a
  flag of `scan`.
- **A scan counts the files in the directories it leaves out by default,
  and `--include-skipped` scans them.** Directories such as `.git`,
  `vendor`, `dist`, `build`, `examples`, `fixtures` and `testdata` inside
  the scan target were left out with no word in the report: an RSA key
  generation call under `testdata/` gave no finding, and the report said
  only `Scanned: 1 files`. When the directories left out by default,
  `node_modules` among them, hold files, the text report and the `pqc` text
  view now print, for example,
  `3 files in 3 directories were not scanned (default rules: examples, fixtures, testdata).`
  and `Scan them with --include-skipped.`; JSON, CSV, SARIF and CBOM output
  print the same on stderr, and SARIF output also carries it as a note in
  `runs[0].invocations[].toolConfigurationNotifications`. JSON output has a
  `skipped` object with `files`, `directories`, `rules` and `paths`, with
  zeros and empty arrays when nothing was skipped. The files are counted
  without being read. A directory that `--exclude` or `--max-depth` would also
  keep out is not counted, and neither is a file that `--include` or
  `--exclude` leaves out; one that the config file's `ignore.files` names as
  well is counted. A directory that cannot be listed, as when its permissions
  do not allow it, is named instead, since its files could not be counted;
  JSON output lists it under `uncounted` in `skipped`.
  `scan`, `gate`, `cbom` and `pqc` take `--include-skipped`, which walks
  these directories; the default exclude patterns that name files, such as
  `*.lock`, still apply. When the target is a repository URL, the `.git`
  directory of the clone the scan makes is not counted, and
  `--include-skipped` does not walk it: the clone creates it, and it is not
  part of the repository.
  [How CryptoScan works](docs/how-it-works.md#directories-left-out-by-default)
  lists every directory left out by default.
- **The clone of an https repository URL takes its user name and password
  from `CRYPTOSCAN_GIT_USERNAME` and `CRYPTOSCAN_GIT_PASSWORD`.** A user name
  and password written into the target URL are on the command line of
  `cryptoscan` and of `git`, where other users of the machine can read them in
  the process list, and in the temporary clone's `.git/config`, and the
  command reference named no way to give the clone a credential. When
  `CRYPTOSCAN_GIT_PASSWORD` is set and the URL starts with `https://`,
  `scan`, `cbom`, `gate` and `pqc` now give git a credential helper that
  reads the two values from the environment, so neither is on a command line
  or in the clone's configuration. git offers the password only to the host
  and port in the URL, and the credential helpers in the user's git
  configuration are not run for that clone. The variables are not used for an
  `http://` URL, or for a URL whose host is not a host name of ASCII letters,
  digits, dots and dashes or an IPv6 address in brackets with no zone, with
  or without a port number: the host is part of the name of the git setting
  for the helper, and git ends that name at the first `=`, so a host such as
  `h.helper=x.example` would set a helper for `https://h`.
  [Private repository URLs](docs/commands.md#private-repository-urls) also
  describes a git credential helper, the other way to keep a credential off
  the command line, and what a credential written into the URL exposes.
- **Every file that a scan leaves out for its name is counted.** A scan of a
  directory does not read documentation and text files, images and other
  binary files, source maps, lock files, backup copies and package metadata.
  Its report did not say so, and read as one that covered them. The text
  report and the `pqc` text view now print, for example,
  `3 files were not scanned because of their kind (documentation or text: 1, binary file: 1, lock file: 1).`,
  followed by `Scan documentation with --include-docs.` when documentation is
  among them. JSON, CSV, SARIF and CBOM output print the same on stderr, and
  SARIF output also carries it as a note in
  `runs[0].invocations[].toolConfigurationNotifications`. The JSON output of
  `scan` and `gate` has a `skippedKinds` array, with the `kind` and the number
  of `files` in each element, which is empty when no such file was left out. A
  file that `--include`, `--exclude` or `--max-depth` leaves out is not counted,
  and a minified file such as `app.min.js` that `--exclude` names is no longer
  listed under `skippedFiles`. The counts do not change the exit code.
- **The folders `docs`, `doc`, `documentation` and `wiki` are named when
  documentation, text or code in them was left out.** No scan reads the code in
  them by default, `gate` included, and no report said so. The sentence with the counts now goes on, for
  example,
  `Of the documentation or text files, 3 are in documentation folders: docs (2), src/wiki (1).`
  When only one file was left out, it reads
  `It is in a documentation folder: docs.` The JSON output of `scan` and `gate`
  lists them under `skippedDocumentationDirs`, with `path` and `files`. The exit code
  does not change.
  [How CryptoScan works](docs/how-it-works.md#files-that-are-not-scanned)
  lists the names.
- **`--include-skipped` reads the files in a folder that is named like a lock
  file.** Code such as `x.lock/in.py` stayed out of the scan with the flag too.
- **`--include-docs` scans documentation, and shows findings that were dropped
  without a word.** `scan`, `gate`, `cbom` and `pqc` take it, and with it they
  read the documentation and text files that a scan leaves out, such as
  `README.md` and the code in `docs`. No flag did so before. Findings in a file,
  other than a dependency manifest, whose path holds `-docs`, `_docs`,
  `-documentation` or `_documentation`, such as `api-docs/app.py`, were dropped
  without a word, and so were those in a certificate or key file in a directory
  named `docs` or `documentation`. They are still withheld, and the reports now
  say, for example,
  `2 findings withheld because the file or folder is named as documentation, such as api-docs.`
  and `Show them with --include-docs.`; the formats other than text print it on
  stderr, SARIF output also has it as a note, and the JSON output of `scan` and `gate` carries the number as
  `documentationSuppressedCount` in `summary`. The name of the scan target
  itself no longer withholds anything. Source code, build scripts and settings
  files in a `docs` folder, such as `docs/app.py`, `docs/Jenkinsfile` and
  `docs/nginx.conf`, are rated as they are anywhere else, so
  `gate --include-docs` fails on a weak cipher in them. A page, such as
  `docs/guide.md`, is rated MEDIUM at most, also for a private key in it. When
  the target of `gate` is a
  documentation file, the report names the flag as the next step. Upgrading:
  `scan` and `gate` on one file named like `sign_docs.py` dropped the findings
  in it and exited 0. They now report them, and exit as for any other file.
- **`**` in a pattern stands for any number of directories, including none.**
  In `--include`, `--exclude` and the config file's `ignore.files`,
  `src/**/*.py` now matches `src/app.py` and `src/api/v1/app.py`, and `**/*`
  matches everything. In place of a directory, `**` stood for exactly one
  before. Upgrading: a pattern such as `src/**/*.pb.go` in `--exclude` or
  `ignore.files` can now leave out more files than it did, directly in `src` and
  more than one directory below it. `--exclude` with `**/*`, `**/**` or `**/`
  left out every directory, and now leaves out the files at the top of the tree
  as well, so that no file is scanned.
- **`scan` and `gate` report Node.js `createCipher` and random values from a
  generator that is not cryptographically secure, as `npx cryptoserve scan`
  does.** `IV-DERIVED-001` (CRITICAL, category `Insecure Mode`) flags
  `crypto.createCipher('<algorithm>', ...)`, which derives the IV from its
  password argument, so every message encrypted with one password uses the
  same IV; `createCipheriv` is not reported. `RNG-WEAK-001` (HIGH, in a new
  `Random Number Generation` category) flags `Math.random()` in JavaScript
  and `random.random()`, `random.randint()` or `random.choice()` in Python
  when `token`, `secret`, `key`, `nonce`, `salt` or `password` (and `iv` in
  JavaScript) follows the call within 40 characters on the same line. The
  expressions and their test inputs come from cryptoserve's misuse rules.
  CryptoScan matches one line at a time, so a `createCipher(` call whose
  algorithm is on the next line is not reported; cryptoserve reported it.
  Neither finding names an algorithm, so a CBOM from `--format cbom` or
  `cryptoscan cbom` does not list either as a component; the JSON, CSV,
  SARIF and text reports list both.
- **`cryptoscan patterns list` and `cryptoscan patterns search <term>`** print
  the detection patterns a scan runs, read from the scanner's own pattern
  definitions, without scanning anything. Each line has the pattern's ID,
  severity, quantum risk, category and name, in the order the scanner checks
  them. `--category` keeps one category, compared as `--ignore-category`
  compares it, and `--quantum` keeps one quantum risk (`vulnerable`,
  `partial`, `safe` or `unknown`). `search` keeps the patterns whose ID, name,
  category, algorithm or description contains the term, ignoring case, and
  those whose regular expression matches the term, so `search kyber` lists
  the ML-KEM pattern. `--format json` adds each pattern's description,
  remediation, references, tags and regular expression. An unknown
  `--category`, `--quantum` or `--format` value is rejected with the accepted
  values, and a search that matches nothing says so and exits 0.

- **Every file of a release has an attestation.** It is a signed record of the
  workflow, the tag and the commit that built the file, and
  `gh attestation verify` checks it. The README shows the command under
  "Download a binary". Releases up to 1.5.0 have no attestation.

### Changed

- **JSON findings no longer carry `securityLevel.quantumSecurityBits`.** It was
  worked out from the algorithm's name, and none of the standards the levels
  come from gives that number.
  `securityLevel` has `nistQuantumLevel`, with 0 when the algorithm meets
  none of the NIST categories, and `classicalBits` where the standard gives a
  number, so it is left out for DES, 3DES, ChaCha20, SHA-1 and post-quantum
  algorithms. A finding with neither has no `securityLevel`. Upgrading: a filter on these numbers can find
  nothing and gives no error. Filter on `severity` or `quantumRisk` instead,
  which every finding has.
- **Release binaries are built with Go 1.26.12, where 1.5.0 used Go 1.21.** They
  hold no path of the machine that built them, and the date that
  `cryptoscan version` prints is the date of the commit, not of the build.
- **The notes on a release page are the version's section of this file.**
- **With `--fail-on`, and under `gate`, a config file found without
  `--config` can no longer pass the run by removing findings or raising the threshold.**
  A `.cryptoscan.yaml` found in the scan target, or in a directory above it,
  that ignored every pattern made
  `cryptoscan scan <dir> --fail-on low` exit 0 on a tree with one
  `rsa.generate_private_key` call, which exits 1 with `--no-config`, and
  `cryptoscan gate` exited 0 on the same tree; a found file holding
  `failOn: critical` let `gate` pass two HIGH findings. Now, when such a
  file's `ignore.patterns`, `ignore.categories` or `minSeverity` removed a
  finding at or above the threshold, a run with `--fail-on` and a `gate` run
  exit 1 and print
  `cryptoscan: exit code 1: a config file found without --config removed N findings at or above <severity>: <path>. Pass --config <path> to apply it and keep the normal exit code, or --no-config to use only command-line options.`
  on stderr, and a `failOn` in such a file sets `gate`'s threshold only when
  it is lower than high; the config block of the text report counts what
  each setting removed by severity and says when the file's `failOn` was not
  applied, and JSON output carries the counts under
  `config.findingsRemoved.bySeverity`. A finding a baseline accepts, from
  `--baseline` or from the file, does not count, so a baseline workflow with
  no new finding keeps exit 0. A baseline written by 1.4.0 records no scan
  root, and for a target such as `.` its root is found from the paths of the
  reported findings. When no reported finding's path is the end of a path
  the baseline lists, for example when the file removed every finding, the
  root is found in the same way from the paths of the findings the file
  removed, and a removed finding the baseline lists at the same path
  relative to that root is accepted. When the root found leaves out a file
  the baseline lists, as when a file added since has the name of a file the
  baseline lists in another directory, or when the file removed every
  finding and files the baseline lists in a subdirectory moved to the top of
  the tree and outnumber the listed files that did not move, a second root
  is looked for in the same way from the paths of the reported and the
  removed findings together, among the directories that hold every file the
  baseline lists, and the removed findings are matched to the entries in three
  steps. Each entry covers one finding. In the first step, a removed finding
  is accepted when an entry the reported findings left lists it at the same
  path relative to the root found first. In the second, a removed finding
  the first step did not accept is accepted when an entry still unused lists
  it at the same path relative to the second root, if one was found. In the
  third, when a second root was found, a removed finding the first two steps
  did not accept is accepted when the entries the reported findings left can
  be given out again, one to each removed finding already accepted and one
  to it, each entry to a finding it lists at the same path relative to
  either root. When `helper.py` and `tools/helper.py` hold the same line and
  the root the reported findings give places the baseline's
  `tools/helper.py` at `helper.py`, the removed finding in `helper.py` takes
  the entry for `tools/helper.py` in the first step; in the third, it moves
  to the entry for `helper.py`, and the removed finding in `tools/helper.py`
  takes the entry for `tools/helper.py`. A removed finding the first two
  steps accept stays accepted. The findings the file removed do
  not change which reported findings such a baseline accepts. Paths kept out
  by `ignore.files` are counted
  under `pathsSkipped` and do not change the exit code; findings suppressed
  by inline `cryptoscan:ignore` comments and findings removed by `--ignore`
  or `--ignore-category` do not count. A file passed with `--config` keeps
  the normal exit code, and so does a scan whose threshold is a `failOn` in
  the file rather than `--fail-on`. `gate` takes `--no-config`. Upgrading: a
  pipeline whose `scan --fail-on` or `gate` run relied on a `.cryptoscan.yaml`
  it did not name, and that file removes a finding at or above the run's
  threshold, now exits 1. So does a `gate` run that relied on
  `failOn: critical` in such a file and has a HIGH finding. Add
  `--config <path>` to the command to keep the file in force. With
  `--no-config` the run leaves the file out, and those findings count.

- **With `--fail-on`, and under `gate`, a config file found without
  `--config` that does not parse stops the run.** The file was left out with
  a warning, and the run went on without its rules. The run now stops before
  anything is scanned, with
  `Error: config file <path> could not be parsed: <error>` and
  `With --fail-on, and with gate, a config file that does not parse stops the scan. Fix the file, or add --no-config to use only command-line options.`
  Without `--fail-on`, `scan` still prints the warning and runs without the
  file, and so do `cbom` and `pqc`.

- **SARIF results use the pattern ID as `ruleId`, so code scanning groups
  findings by pattern.** The location-specific ID moves to
  `properties.findingId`. Alerts from earlier uploads carry the old rule IDs;
  after the first upload from this version, check which alerts closed, which
  opened and which dismissals remain.

  On `crypto-samples`, the 110 results point at 25 rules, one for each
  pattern, where they pointed at 110 rules. A rule's name, descriptions, help
  and `defaultConfiguration.level` are its pattern's rather than those of its
  first result's finding, and each result keeps its own `level`. A result
  whose finding's description is not its rule's, such as a trust finding on a
  certificate signed by a listed key, adds that description to its message.
  A result whose finding's remediation is not its rule's help adds
  `Remediation:` and that remediation to its message: a trust finding's
  remediation follows the use of the listed key it matched, and a rule-3
  match of `TRUST-DISTRUSTED-ROOT-001`, on the removed root's own
  certificate, gives the action for each kind of file that holds it, where
  its rule's help is the action for a certificate the root signed. The
  results carry no `partialFingerprints`.

- **A JSON finding also names its severity.** `severity` is still a number,
  from 0 (INFO) to 4 (CRITICAL), as in `"severity": 3`. The new key
  `severityName` holds the name, as in `"severityName": "HIGH"`, the form
  `summary.bySeverity`, the text report and CSV use. The `scan`, `gate`, `pqc`
  and `patterns` commands all write both keys. A JSON report whose `severity`
  is a name, as builds made between 1.5.0 and this release wrote it, still
  loads as a `--baseline`.
- **CBOM components describe more of what was found.** In `--format cbom` and
  `cryptoscan cbom` output, AES-GCM and ChaCha20-Poly1305 have the primitive
  `ae`, the CycloneDX value for authenticated encryption, where they had
  `other` and `mac`. TLS findings are `protocol` assets with
  `protocolProperties` of type `tls` and the TLS version their match names,
  one component per version, where they were algorithm assets with primitive
  `other`. Findings in the `Configuration`, `Library Import` and
  `PQC Library Import` categories that name no algorithm, such as
  `Hardcoded Key Size` and `Post-Quantum Crypto Library`, are left out of the
  CBOM rather than written as algorithm components with no properties; the
  other formats still report them. A finding with a recorded key size is a
  component of its own, named with the size, such as `RSA-1024` with
  `classicalSecurityLevel` 80. One `RSA` component used to hold every RSA
  finding with the level of the first one, which on `crypto-samples` gave 80
  to all 15 occurrences; RSA findings with no recorded size now carry no
  classical level, and `nistQuantumSecurityLevel` 0 as every RSA finding does.
  [CBOM fields](docs/cbom-fields.md) lists each field as it is now.
- **A CBOM names what was scanned in `metadata.component`.** CycloneDX defines
  that field as the component the BOM describes. Releases 1.1.0 to 1.5.0 wrote
  a summary of the result there, a `cryptographic-asset` named
  `Cryptographic Inventory Summary` with a description such as
  `Migration Readiness: 37.5% (CRITICAL)`. `--format cbom` and
  `cryptoscan cbom` now write a component with the `bom-ref` `scan-target`, of
  type `file` for a single file and `application` for a folder or a
  repository. Its name is the last element of the path to the scanned folder
  or file, the folder's own name for a target such as `.`, or the repository's
  URL without the user name, password, query and fragment in it. The rest of
  the path is not written, since a CBOM is shared and the path shows how the
  machine that ran the scan is laid out. The score and its risk level are now
  two entries of `metadata.properties`: `cryptoscan:migrationReadiness:score`,
  with a value such as `37.5`, and `cryptoscan:migrationReadiness:level`, with
  a value such as `CRITICAL`. A scan that found nothing to score writes
  neither. Upgrading: a program that read the score from
  `metadata.component.description` has to take it from the `value` of the
  `metadata.properties` entry whose `name` is
  `cryptoscan:migrationReadiness:score`, and the level from the one named
  `cryptoscan:migrationReadiness:level`.
- **A CBOM gives a location from the scanned folder for a name that starts
  with two dots.** Findings in a file such as `..keys.py`, or below a folder
  such as `..conf`, had the full path in `evidence.occurrences[].location`.
- **The text report.** The footer no longer ends with the CSNP mission
  statement. A file with one finding reads `(1 finding)` in the TOP PRIORITY
  FILES rows and in the `--group-by file` headers, where it read
  `(1 findings)`. The list printed while the scan runs stops after 200
  matches with the line
  `Matches after the first 200 are not listed while the scan runs; the report lists every finding.`,
  and the stream footer says how many matches the scan found; the report
  after it still lists every finding.
- **Help text.** `cryptoscan --help` opens with what the tool finds, where it
  opened with `A powerful tool for discovering cryptographic algorithms`.
  `scan --help` says that the report classes SHA-2 and AES as PARTIAL and that
  `--include-quantum-safe` lists the SHA-2 findings, and the AES findings at
  INFO severity other than AES-GCM and AES-ECB, that a default scan leaves
  out, where it called them quantum-safe; `pqc --help` calls them PARTIAL too. The `--fail-on` help says
  that, when neither the flag nor `failOn` in the config file is set, the scan
  exits 1 when any finding is CRITICAL.
- **The release archives use the current GoReleaser keys, and the Homebrew
  definition stays a formula.** `goreleaser check` (GoReleaser 2.17.1)
  reported `archives.format`, `archives.format_overrides.format` and `brews`
  as deprecated and exited 2. The archives now set `formats`, and a snapshot
  build writes the same six archives as before: tar.gz for Linux and macOS,
  zip for Windows. `brews` stays, so `goreleaser check` still exits 2: the key
  that replaces it writes a cask, Homebrew quarantines the download of a cask,
  and macOS does not start a quarantined binary that is not notarized. The
  formula is written to `dist/homebrew/Formula/cryptoscan.rb` and is still not
  uploaded to a tap (`skip_upload: true`). Its test now checks that
  `cryptoscan --version` prints the version the formula installs.
- **A scan target URL is printed, reported and saved without its user
  information.** The JSON report's `scanTarget`, the `scanTarget` read from a
  `--baseline` file, the text and `pqc` reports, the line printed when no file
  was scanned, and an error that quotes the target name a repository URL
  without the user name and password in it. The clone uses the URL as it was
  typed.
- **`CERT-VALIDATION-BYPASS-001` reports four more ways of turning
  certificate verification off**, the JavaScript and Python spellings that
  `npx cryptoserve scan` reports: `rejectUnauthorized: false`,
  `process.env.NODE_TLS_REJECT_UNAUTHORIZED` assigned `0` with `=` or `||=`,
  `ssl._create_unverified_context`, called or assigned to
  `ssl._create_default_https_context`, and a `checkServerIdentity` that
  returns `undefined`, `null` or `true` or has an empty body. A `0` that only
  starts a longer value, such as `0.5`, `0x1` or `'00'`, is not reported, and
  neither is the variable's name in a comment, an object property or on
  another object. A `checkServerIdentity` whose parameters or body continue
  on the next line is not reported; cryptoserve reported it.
  `--ignore CERT-VALIDATION-BYPASS-001` and an inline ignore
  for the ID now leave these findings out as well. The finding's effort line
  no longer names Go's `InsecureSkipVerify`; it reads "Immediate action
  required - remove the setting that turns off certificate verification" in
  every language.
- **A finding that needs no change prints `Guidance:` instead of `Fix:`.** That
  is a finding at INFO severity whose algorithm is not quantum vulnerable and
  has no language-specific replacement, such as a use of ML-KEM or
  AES-256-GCM, so `ML-KEM is NIST-approved and quantum-safe.` is no longer
  labelled a fix. On `crypto-samples`, 53 of the 110 findings print `Fix:` and
  57 print `Guidance:`, where 1.5.0 prints `Fix:` for all 110.
  `--group-by file` prints the same lines. JSON findings carry the sentence
  in the new `guidance` field, with `fix` empty when `guidance` is set. SARIF
  output has no such field and CSV output no such column.
- **The `crypto-js` dependency finding names its replacement.** It reads
  `Replace crypto-js with node:crypto in Node.js or the Web Crypto API (crypto.subtle) in the browser, then remove crypto-js from package.json`,
  where 1.5.0 reads
  `Consider using Web Crypto API or node:crypto for better security`. SARIF
  carries the text as the `help.text` of the `DEP-crypto-js` rule in
  `runs[0].tool.driver.rules`, whose result has the finding ID
  `DEP-crypto-js-package.json`, and CSV carries it in the Remediation column.
- **`gate` fails on a single file that it does not search because of its
  name.** `cryptoscan gate README.md` searched nothing and exited 0. So did
  `gate` on any other documentation or text file, such as `CMakeLists.txt`, and
  on a lock file, an image or other binary file, a source map, a backup copy,
  package metadata, a minified file such as `app.min.js`, or a manifest that
  CryptoScan has no reader for, such as `build.gradle`. When such a file is the
  target, it is now listed as not analyzed, with the reason and a next step, and
  `gate` and `scan --fail-on` exit 1. `docs/how-it-works.md` lists the names.
  Upgrading: `gate <file>` on a file CryptoScan leaves out by its name now exits
  1 and says why. For a step that runs `gate` on each changed file, list them
  under `ignore.files`, as in `"*.md"`, in a config file that you name with
  `--config`, or run `gate` on the directory, where they do not change the exit
  code.

- **A run says when its report replaces a file that it scanned.** A file that
  is already at the `--output` path of `scan` or `cbom` is scanned like any
  other file, and the report then replaces it, as in 1.5.0. A report quotes the
  code it lists, so a second run of
  `cryptoscan scan . --format sarif --output results.sarif` finds that code
  again, in `results.sarif`. The run now says so once, on stderr:
  `cryptoscan: results.sarif already existed, so it was scanned like any other file. This run's report has replaced it.`
  It also says how to keep reports out of your scans: delete that file and
  write reports outside the scanned folder, or scan with
  `--exclude ./results.sarif`. Patterns that the command has in `--exclude`
  already stand in that line too, since the last of two such flags counts. The
  commands in `docs/ci.md` that write a report or read a baseline in the
  scanned folder now pass that file to `--exclude`.

- **Builds from main left saved reports out of the scan; this release reads
  them.** `scan`, `gate`, `cbom` and `pqc` read every file that their rules on
  names and directories admit, also one that starts like a report, as 1.5.0
  does. A compiled program, which they know by its first bytes, and a minified
  file are left out as before. Builds from main since commit 247a2e3b left out
  a file that starts like a CryptoScan report, and `gate` passed on the code in
  it. They left out the file at the `--output` path as well. The
  `--include-reports` flag, which `docs/ci.md` on main described from
  2026-10-22, is gone: a command that passes it stops with
  `unknown flag: --include-reports`. To keep saved reports out of a scan, write
  them outside the scanned folder or pass their paths to `--exclude`.

- **A pattern that starts with `./` names a path in the scanned directory
  itself.** `--exclude "./setup.py"` left out every `setup.py` in the tree,
  because the `./` was dropped. It now leaves out the one in the scanned
  directory. `ignore.files` reads such a pattern in the same way, and so does
  `--include`. Upgrading: in `--exclude` and `ignore.files`, a pattern such as
  `./setup.py` or `./generated/*` now leaves out less. To leave the name out at
  any depth, write `setup.py` or `generated/*`.

### Fixed

- **OpenSSL calls such as `ECDSA_do_sign` and `ECDH_compute_key` are reported.**
  ECC-001 did not match a name that goes on with an underscore, so code that
  calls `ECDSA_do_sign`, `ECDSA_verify` or `ECDH_compute_key` gave no finding.
  Names that start with `ECDSA_` or `ECDH_` are now ECC-001 findings. Upgrading:
  these findings are new to the report and to a saved baseline, and a HIGH one
  fails `gate`. Thanks to Rajvira10 (#20, #121).
- **Source code whose file name starts like a document's is scanned.** A name
  that starts with `readme`, `changelog`, `contributing` or `license` made a
  file documentation, so `license_check.go` and `readme_generator.py` were left
  out of every scan. A file in a programming language is now scanned whatever
  its name starts with, and so is a program without an ending, such as
  `license-checker`. `LICENSE`, `LICENSE.txt` and `README` stay documentation,
  and so does a template of a `.md`, `.markdown`, `.rst` or `.txt` file, such as
  `README.md.erb`. Upgrading: findings in such a source file are new to the
  report, and a HIGH or CRITICAL one fails `gate`. A translated document whose
  language code is also an ending of source files, such as `README.cs` or
  `README.pl`, is scanned as source too; `--exclude` leaves it out.
- **A report with nothing to score prints no score.** A project without
  cryptography, and a report whose findings are all in the baseline, got a
  migration readiness of `0.0% [CRITICAL]` and the advice "No cryptographic
  assets discovered". The box now says `No findings to score, so there is no
  score.` and how many files were read, in the `scan`, `gate` and `pqc`
  reports. A report that is empty because of a baseline ends with, for
  example, `No new findings: 3 findings are in the baseline`. When findings
  were withheld, are below `--min-severity`, or are left out by `--ignore` or
  `--ignore-category`, the report says that, with or without a baseline, and
  has no check mark. Library imports, SHA-2 and AES findings, which are left
  out by default, do not remove the check mark after a baseline. When there is
  no other reason and library imports, or
  SHA-2 and AES findings, are left out by default, it says so and gives the
  command that shows them. All of these ended with
  `No cryptographic findings detected`. `narrativeSuppressedCount` in JSON
  keeps its number when a baseline is used, where it became 0. In JSON every
  `migrationScore` key is still there: `score` and `totalCount` are 0, and
  `level` is `UNSCORED` where it was `CRITICAL`
  ([#85](https://github.com/csnp/cryptoscan/issues/85)).
- **Source piped to a scan is read from its first byte.** When the target is a
  pipe, as in `git show HEAD:server.crt | cryptoscan gate /dev/stdin`,
  releases 1.0.0 to 1.5.0 lose the first eight bytes it holds to the check for
  a compiled program. The first line of a PEM file then no longer names it, so
  a certificate gives no finding. Neither does a call to `md5.New()` at the
  start of the pipe, and `gate` in 1.5.0 exits 0. On macOS a file on standard
  input loses them too, and when another command has read part of such a file
  before, only the rest is searched: with nothing left, `gate` in 1.5.0 exits
  0. A pipe made with `mkfifo` is opened more than once, so its scan can wait
  for a second writer. The target is now opened once and read in one pass, a
  file from its start, and the byte count given for a pipe, which was too low,
  is what was read.
- **Patterns for file names no longer keep standard input or a pipe out of the
  scan.** Standard input is called `stdin` whatever it holds, so in releases
  1.0.0 to 1.5.0 `scan /dev/stdin --include "*.py"` reads nothing and exits 0. A
  pattern in `--exclude`, or from 1.3.0 in `ignore.files`, that matches `stdin`
  does the same, and so does a pipe made with `mkfifo` whose name ends in
  `.bak`. No rule on names applies to a pipe now, or to a file on standard
  input.
- **A file or directory that cannot be read fails `gate` and
  `scan --fail-on`.** Releases 1.0.0 to 1.5.0 leave out a source file, a
  dependency manifest or a directory that they cannot read, as when its
  permissions do not allow it, without a word, and the run exits 0; 1.5.0
  lists this for files as a known limitation. It is now listed as not
  analyzed, with the reason and a next step, so `gate`, `scan --fail-on` and a
  scan with a `failOn` key in its config file exit 1. The same goes for a
  target that is one file or a pipe and is not searched because of what it
  holds, a compiled program or minified code, where `gate` exited 0 too. In a
  scanned directory, a compiled program or a minified file still does not
  change the exit code. To leave out what cannot be read, pass its path, as
  seen from the scanned directory, or the name of a file that is itself the
  target, to `--exclude`, or list it under `ignore.files` in a config file that
  you name with `--config`.
  The text report, and stderr where no text report is on the screen, name up
  to ten files and directories that could not be analyzed and count the rest;
  JSON and SARIF list them all. When no finding fails the run, stderr says what
  did, as in `cryptoscan: exit code 1: 1 file could not be analyzed.`, and the
  text report says `No findings reported` in place of the line with the check
  mark.
- **ML-KEM-1024 and ML-DSA-87 are written with NIST category 5, not 1.** A CBOM
  gave every ML-KEM, ML-DSA and SLH-DSA component
  `nistQuantumSecurityLevel` 1, whatever parameter set the source named. The
  level is now the one FIPS 203, 204 or 205 gives the parameter set, and there
  is none when the source does not name one. RSA, DSA, DH and elliptic-curve
  components carry 0, which in CycloneDX says that they meet none of the
  categories. Reported by an outside user in issue #122.

- **A CBOM no longer carries a classical strength that the source does not
  show.** AES with no key length was written with `classicalSecurityLevel` 256,
  and so was a library that provides AES among other algorithms. The number of
  bits is now written for AES with a named key length and for RSA with a 1024
  or 2048-bit key, as in SP 800-57 Part 1. It is left out for everything else,
  including ML-KEM, ML-DSA and SLH-DSA, whose standards give a category and no
  number of bits. The JSON report and the CBOM now have the same values.
  `docs/cbom-fields.md` lists each level with its source, and says why the
  other algorithms have none. Reported by an outside user in issue #122.

- **A project that uses the Falcon web framework is no longer reported as using
  FN-DSA signatures.** `import falcon`, `falcon.API()` and `falcon` in a
  `setup.py`, `setup.cfg`, `environment.yml`, `requirements.in` or `Dockerfile`
  each gave a post-quantum finding, which also raised the migration readiness
  score. Falcon is now reported with a parameter set, as in `falcon512`,
  `Falcon-1024` and `pqcrypto.sign.falcon_512`, with some post-quantum
  libraries and key types, or as the value of a signature setting, as in
  `signature_algorithm: falcon`. `OQS_SIG_alg_falcon_512`, which was missed, is
  found. The same is fixed for Kyber, also the name of a Go library for
  elliptic curves and of a token exchange, and for LMS, also short for learning
  management system. Upgrading: one of the three names in any other place no
  longer gives a finding. That includes settings such as `algorithm: falcon`,
  `signature_scheme: falcon`, `kem_type: kyber`, `kem_algorithms: [kyber]` and
  `algorithms = ["kyber"]`, the build option `--enable-lms`, and libraries such
  as the npm packages `falcon-crypto` and `kyber-crystals`, `lms-go` in Go and
  `lms` in Python's `cryptography`. Reported by an outside user in issue #122.
- **A baseline written by 1.4.0 accepts the reviewed findings in a file that
  did not move when every file it lists is in one subdirectory and most of
  them moved to the top of the tree.** In a tree where `tools/keys.py` holds
  an RSA key generation and `tools/a.py` and `tools/b.py` each hold a
  Blowfish line, with a baseline in the form 1.4.0 writes (no
  `metadata.scanRoot`, `scanTarget` `.`) written from inside the tree before
  `tools/a.py` and `tools/b.py` moved to `a.py` and `b.py`, the paths `a.py`
  and `b.py` gave the baseline the root of `tools/`. That directory holds
  every listed file, so the change in the next entry does not by itself look
  for another root, and under it the entries of `tools/keys.py` are keyed at
  `keys.py`.
  `cryptoscan scan . --stream=false --format json --baseline ../baseline.json`
  listed RSA-001 twice and KEYSIZE-001 in `tools/keys.py`, which did not
  move, as new, and `cryptoscan gate . --baseline ../baseline.json` exited 1
  with no config file, as did `scan --fail-on high`. When
  the directory proposed by the most files holds every listed file, the next
  directory proposed that also holds every listed file is now found, and the
  reported findings are matched with the same three-step method under the
  first directory and then under that one; the removed findings the first
  directory does not accept are set against the entries left under that
  directory as well. In the tree above, the report lists no finding, and
  `gate` exits 0 with no config file, with `--no-config` and with a
  `.cryptoscan.yaml` that ignores RSA-001 and KEYSIZE-001, as does
  `scan --fail-on high`. With a baseline that records its root,
  written from the same tree before the move, the report lists the
  BLOWFISH-001 findings in `a.py` and `b.py` and `gate` exits 0, as before.

- **A baseline written by 1.4.0 accepts the reviewed findings in files that
  did not move after files it lists in a subdirectory moved to the top of
  the tree.** A baseline written by 1.4.0 records no scan root, and for a
  target such as `.` its root is found from the paths of the reported
  findings: the directory proposed by the most files the baseline lists was
  used, and that could be a subdirectory that a listed file is not under. In
  a tree where `keys.py` holds an RSA key generation and `tools/a.py` and
  `tools/b.py` each hold a Blowfish line, with a baseline written by 1.4.0
  from inside the tree before `tools/a.py` and `tools/b.py` moved to `a.py`
  and `b.py`, the paths `a.py` and `b.py` gave the baseline the root of
  `tools/`, which `keys.py` is not under.
  `cryptoscan scan . --stream=false --format json --baseline ../baseline.json`
  listed RSA-001 twice and KEYSIZE-001 in `keys.py`, which did not move, as
  new, and `cryptoscan gate . --baseline ../baseline.json` exited 1 with no
  config file, while a `.cryptoscan.yaml` found in the scan target that
  ignores RSA-001 and KEYSIZE-001, with or without BLOWFISH-001, made the
  same `gate` run exit 0. When the directory proposed by the most files
  leaves out a file the baseline lists, the directory every listed file is
  under is now found in the same way, and the reported findings are matched
  against the entries in three steps, as the removed findings are: each
  finding in turn takes the first entry that matches it
  under the directory every listed file is under, then, for a finding still
  without one, the first entry that matches it under the directory proposed
  by the most files; a finding still without one then takes an entry that
  matches it under either directory when the finding holding that entry can
  move to another entry it also matches, and so on, so both findings keep
  an entry. Giving out the entries under one directory and then the other,
  with no finding able to move, can give one finding's own entry away:
  `tools/tool.py` and `tools/tools/tool.py` hold the same line; when
  `tools/tool.py` moves out to the top of the tree as `tool.py` and
  `tools/tools/tool.py` moves into the path it left, `tools/tool.py`'s entry
  matches `tools/tools/tool.py`'s finding, which now sits at
  `tools/tool.py`, under the directory every listed file is under, and
  matches `tool.py`'s finding under the directory proposed by the most
  files; given out under the first directory before the second, it goes to
  `tools/tools/tool.py`'s finding, leaving `tool.py`'s finding, which
  matches only its own entry and only under the second directory, with
  nothing. The three-step method gives each finding its own entry instead.
  In the tree above, and in this one, the report lists no finding, and
  `gate` exits 0 with no config file and with either config file. With a
  baseline that records its root, written from the same tree before the
  move, the result is the same as before: in the tree above, the report
  lists the BLOWFISH-001 findings in `a.py` and `b.py` and `gate` exits 0;
  in this one, the report also lists the SHA1-001 finding in `tool.py`, at
  HIGH, and `gate` exits 1.

- **The `Scan without it:` line of a `gate` run names a gate.** In a `gate`
  run, and in a `scan --fail-on` run, the config block's `Scan without it:`
  line cited `cryptoscan scan <dir> --no-config`, whose exit code follows
  `scan`'s default rather than the run's threshold. It now reads
  `cryptoscan gate <dir> --no-config` and
  `cryptoscan scan <dir> --fail-on <severity> --no-config`.

- **A Git URL scan gives paths inside the repository.** `cryptoscan scan`
  with a repository URL clones it into a temporary directory and removes the
  directory when the scan ends, and every path in the report pointed into
  it, as in `/var/folders/.../T/cryptoscan-261244270/paramiko/pkey.py`, a
  file that no longer existed. Each finding's `file` and `verify` command,
  `migrationScore.topRiskFiles`, `skippedFiles`, `unanalyzedFiles` and the
  list printed while the scan runs now give the path relative to the
  repository root, as in `paramiko/pkey.py`. The JSON report of a URL scan
  no longer carries `metadata.scanRoot`, which named the removed directory.
  A `--baseline` written by an earlier URL scan, with the old paths, still
  covers the same findings.

- **Files with the same risk score are listed in the same order on every
  run.** `migrationScore.topRiskFiles` in JSON output, and the
  `TOP PRIORITY FILES` box of the text report, ordered files by risk score
  alone, so files that tied came out in a different order from run to run.
  When the tie fell at the fifth place, which files made the list changed
  too. With three copies of `crypto-samples` in one directory, six runs of
  `cryptoscan scan <dir> --format json --no-config` gave six different
  lists. Files that tie are now ordered by path.

- **`scan --group-by FILE` groups the report, and `gate` and `pqc` follow
  `format: JSON` in a config file.** `--group-by`, and `format` in a config
  file, accept a value in any letter case, but `scan --group-by`, and `format`
  under `gate` and `pqc`, took effect only in lower case. `--group-by FILE`
  printed the ungrouped report, and with `format: JSON` or `format: SARIF` in
  the file, `gate` printed its text report, as `pqc` did with `format: JSON`,
  with no error and no notice. They now print what `file`, `json` and `sarif`
  give. On the command line, `gate` and `pqc` still refuse `--format JSON`
  with an error.

- **A scan that read no files no longer reports a clean result.** A scan of an
  empty directory, or of one where every file was left out, printed
  `Scanned:  0 files • 0 lines • 0 B` and then a check mark with
  `No cryptographic findings detected`, although nothing was checked. In
  color, the stream footer also opened with a check mark:
  `Scan complete: 0 findings in 0 files`. When no file is scanned, the text
  report now prints `Nothing was checked: no files were scanned under <target>`
  in place of the check mark line, and the stream footer prints the same line
  under `Scan complete: 0 findings in 0 files`, with no check mark. When a
  config file's `ignore.files` kept every file out, this line replaces
  `No findings reported: the config file kept N files out of the scan`; the
  config summary above it still names the file and what it kept out. The
  check mark line now appears only when at least one file was scanned. JSON,
  SARIF, CSV and CBOM output now print the line on stderr, above the counts
  that explain it. JSON output already records `filesScanned` as 0.

- **The pqc view says that nothing was checked when no file is scanned.**
  `cryptoscan pqc` on an empty directory, or on one holding only a file the
  scanner does not read, such as a `README.txt`, printed `None found.` under
  `Post-quantum algorithms found`, `Hybrid constructions found` and
  `Quantum-vulnerable algorithms`, which read as a clean result although no
  file was read. When no file is scanned, the view now prints
  `Nothing was checked: no files were scanned under <target>`, the line the
  scan report prints, in place of those three lists; the readiness score and
  the QRAMM Dimension 1 levels still follow. A scan that read at least one
  file prints the three lists as before. The `--format json` output of `pqc`
  adds `filesScanned`, the count `scan` reports under the same key: 0 for
  those two directories, and the same count as `scan` for `crypto-samples`.
  pqc still exits 0.

- **Dependency findings for libraries without post-quantum algorithms name a
  change.** Eleven of the libraries the scanner recognizes in dependency
  manifests, among them `node-forge`, `tweetnacl`, `jose` and `pycryptodome`,
  printed `Fix: Plan migration to a PQC-capable library or enable hybrid mode when available.`,
  which names no change to make. Each library without post-quantum
  algorithms now names what to move and what to move it to and, for
  public-key algorithms in a Python, JavaScript, Go, Java or Rust library,
  the post-quantum library the remediation engine names for that language,
  for example
  `Add liboqs-node and move RSA from node-forge to ML-KEM-768 for encryption and key exchange and ML-DSA-65 for signatures`.
  The `cryptography` entry, which said
  `Add liboqs-python for PQC support alongside cryptography`, now names what
  to move as well. The text is the `Fix:` line of the text report and the
  `fix` and `remediation` fields of JSON findings; SARIF writes it as the
  `help.text` of the finding's rule, and CSV in its Remediation column.

- **The dependency insight lists its libraries in name order.** In
  `--format json` output, the `description` of the `dependency_update`
  insight names the quantum-vulnerable libraries found in dependency
  manifests after `Libraries detected:`. That list followed the iteration
  order of a Go map, which changes from run to run, so scans of the same tree
  could give different lists. Eight scans of a directory whose `package.json`
  depends on `node-forge`, `tweetnacl` and `jose` and whose
  `requirements.txt` lists `pycryptodome`, `pynacl` and `cryptography` gave
  four different lists, each naming two of the six libraries, one for each
  manifest. The list now names all six, sorted by name, as in
  `Libraries detected: cryptography, jose, node-forge, pycryptodome, pynacl, tweetnacl.`,
  and the same eight scans give that one list.

- **A directory whose name differs only in letter case from one a scan leaves
  out by default is scanned like any other directory.** A directory named
  `Dist` was entered and the files directly in it were scanned, while a
  directory inside it was left out. For a tree holding `Dist/top.py` and
  `Dist/sub/s.py`, `cryptoscan scan . --format json` gave findings in
  `Dist/top.py` alone and `filesScanned` 1, and neither the JSON nor the text
  report named `Dist/sub`. Directories named `Build`, `Out`, `Bin` and
  `Coverage` were split the same way. The
  default rules now match a name only in the letter case
  [How CryptoScan works](docs/how-it-works.md#directories-left-out-by-default)
  shows, so the same scan gives findings in both files, `filesScanned` 2 and
  nothing skipped. The rules for the directories below `standalone` and for
  `target/apidocs` match the same way: `Standalone/sub` and a
  `TARGET/APIDOCS` directory, which were left out, are scanned. A directory
  named `dist` is left out as before, and so are the directories below one
  named `standalone`.

- **A `baseline` path in `.cryptoscan.yaml` is resolved from the file's
  directory.** A relative `baseline: baseline.json` in a config file was
  opened from the working directory, so `cryptoscan gate path/to/project`
  run from another directory failed with
  `Error: failed to load baseline: open baseline.json: no such file or directory`
  although the file sat beside the config. The path is now resolved from the
  directory of the config file that names it; `--baseline` on the command
  line is still resolved from the working directory, and an absolute path is
  unchanged. A config file in a directory above the scan target whose
  relative `baseline` was meant to be found from the working directory needs
  the path written from the file's directory, or `--baseline` on the command
  line.

- **`--min-severity`, `--ignore` and `--ignore-category` remove crypto
  libraries found in dependency manifests.** For a directory holding only a
  `package.json` that depends on `crypto-js`,
  `cryptoscan scan . --no-config --format json --min-severity critical`
  reported `DEP-crypto-js-package.json`, severity MEDIUM, category
  `dependency`, and so did `--ignore DEP-crypto-js`, `--ignore "DEP-*"` and
  `--ignore-category dependency`. A `.cryptoscan.yaml` with
  `minSeverity: critical`, or with `DEP-crypto-js` under `ignore.patterns` or
  `dependency` under `ignore.categories`, left it in as well, and the text
  report said `It removed no findings and kept no files out of the scan.`
  Each of these rules now leaves the finding out of the report and out of the
  findings printed while the scan runs, and the config file's summary counts
  it under the setting that removed it, as in
  `ignore.patterns removed 1 finding`. `--ignore` takes a dependency
  finding's pattern ID, such as `DEP-crypto-js`, or its `id`, such as
  `DEP-crypto-js-package.json`, as it takes `MD5-001` or `MD5-001-3-9` for a
  finding in a source file. On the same directory,
  `cryptoscan gate . --fail-on medium --ignore DEP-crypto-js` exited 1 and
  now exits 0, and `cryptoscan cbom . --ignore-category dependency` now
  leaves `crypto-js` out of the CBOM. The migration readiness score is
  computed from the findings left in the report, as it already was when
  these rules removed findings in source files, so a rule that removes a
  dependency finding can now change the score: `--min-severity medium`
  leaves out a quantum-safe library reported at INFO, such as `circl` in a
  `go.mod`. On a tree with a `package.json`, a `requirements.txt`, a `go.mod`
  and a Python file, a scan without these rules gives the same 9 findings,
  score and exit code as before.

- **SARIF artifact URIs are relative to the scan target when the target is
  given as a relative path.** `cryptoscan scan crypto-samples --format sarif`
  gave each of its 110 results the absolute path of its file on the machine
  that ran the scan, and so did `cryptoscan scan . --format sarif`, the form
  `docs/ci.md` runs, while a scan of the target's absolute path gave paths
  relative to it, such as `CryptoSamples.java`. With a relative target, the
  notification for a file that could not be analyzed carried the absolute
  path too. The reporter related each path to the target as typed; it now
  relates it to the directory the scan walked. On `crypto-samples`,
  `scan crypto-samples`, `scan .` run in it and a scan of its absolute path
  now write byte-identical SARIF reports, whose URIs are the paths the CBOM's
  evidence locations give. A scan of a single file gives the file's name as
  its URI, as in `CryptoSamples.java` for `crypto-samples/CryptoSamples.java`,
  where a scan of the file's absolute path gave `.`.
- **`LICENSE` is the published Apache License 2.0 text, with this project's
  copyright line.** The appendix that follows `END OF TERMS AND CONDITIONS`
  was left out, and the definition of "Contribution" read "submitted to the
  Licensor for inclusion in the Work", where the text the Apache Software
  Foundation publishes at https://www.apache.org/licenses/LICENSE-2.0.txt
  reads "submitted to Licensor for inclusion in the Work". Both now match it,
  and the copyright line replaces the placeholder line in the appendix.
  Two tests in `cmd/cryptoscan` compare `LICENSE` with a copy of the published
  file and fail at the first difference.
- **A file skipped as minified is now named in the report.** Scanning a
  directory that held only `app.js`, one 674-byte line calling
  `crypto.createHash("md5")`, printed `Scanned:  1 files • 0 lines • 675 B`
  and `No cryptographic findings detected`, and nothing said the file had
  been skipped as minified. A file named `app.min.js` was left out without a
  word as well. The text report of `scan` and `gate` now lists each such file
  after the severity breakdown, with the reason:
  `minified or generated: its lines average 674 bytes`,
  `minified: the file name ends in .min.js`, or, for a file with a line too
  long for the scanner to read, `minified or generated: a line is 1 MB or
  longer`. It names up to ten files and counts the rest. The JSON reports of
  `scan` and `gate` carry the files under `skippedFiles` on every scan, as an
  empty array when nothing was skipped, and for JSON, SARIF, CSV and CBOM
  output the files are also named on stderr. A minified file that `--include` or the documentation
  rule would have left out anyway is not listed. For a file in a scanned
  directory the exit code does not change, with or without `--fail-on`.
- **A file listed as not scanned is no longer counted as scanned.** A file
  skipped because its lines average above the minified threshold, or because
  a line is 1 MB or longer, was read before the skip and counted in the
  summary's `Scanned:` line, in `filesScanned` and `bytesScanned` in JSON, and
  in `languageStats`, and 1.5.0 does not say that the file was skipped. A
  directory holding only `app.js`, one 365-byte line calling
  `crypto.createHash("md5")`, printed `Scanned:  1 files • 0 lines • 366 B`;
  it now prints `Scanned:  0 files • 0 lines • 0 B`, `filesScanned` is 0, and
  the report lists the file as not scanned. A file skipped by its name, such
  as `app.min.js`, was already left out of these counts.
- **A package.json that starts with a UTF-8 byte order mark is now read.**
  npm 11.20.0 reads such a file, but the scanner could not decode it, and the
  report had no finding and no notice for it while counting it in the
  `Scanned:` line and in `filesScanned`. A directory holding only a
  package.json made of the bytes EF BB BF followed by
  `{"name": "fixture", "version": "1.0.0", "dependencies": {"crypto-js": "^4.2.0"}}`
  and a newline printed `Scanned:  1 files • 0 lines • 84 B` and
  `No cryptographic findings detected`; it now reports the
  `DEP-crypto-js-package.json` finding. The mark is removed before a
  dependency manifest is parsed, so a `requirements.txt` that starts with one
  and has `cryptography==41.0.0` on its first line now reports
  `DEP-cryptography-requirements.txt`, where it reported nothing.
- **A package.json that cannot be decoded is now named in the report.** It
  had no finding and no notice, and was counted as scanned. It is now listed
  under `unanalyzedFiles` in JSON, in the text summary and as an error-level
  `toolExecutionNotifications` entry in SARIF, with the line where decoding
  stopped and the reason, such as `not valid JSON: unexpected end of JSON
  input` or `unexpected JSON array in "dependencies"`, and for JSON, SARIF,
  CSV and CBOM output it is also named on stderr. It is left out of the
  `Scanned:` line, `filesScanned` and `bytesScanned`. With `--fail-on` set,
  and in `gate`, such a file makes the run exit 1, as a file whose analysis
  stopped on an internal error does; without `--fail-on`, `scan` exits as
  before. The text summary asks for the file to be reported at the issue
  tracker only when a listed file stopped on an internal error.
- **A manifest that lists two known crypto libraries now gives a finding for
  each.** Each dependency finding is put on line 1 of its manifest, and
  findings with the same file, line and category were merged into one, so the
  report kept one of the libraries a manifest lists and dropped the rest. A
  `requirements.txt` holding `cryptography==41.0.0` and
  `pycryptodome==3.20.0` reported only `DEP-cryptography-requirements.txt`,
  and its text report printed `Scan complete: 1 finding in 1 file` and
  `1 repeats a match of the same kind on the same line and is counted with
  it.` It now also reports `DEP-PyCryptodome-requirements.txt`, the text
  report prints `Scan complete: 2 findings in 1 file` without that line, and
  the JSON findings, SARIF results, CSV rows and CBOM components of the scan
  hold two entries each, where they held one. A package.json whose
  dependencies are `crypto-js` and `node-forge` reported one of them, and
  which one could change between runs: of 12 JSON scans of one such
  directory, 11 kept `crypto-js` and one kept `node-forge`. Each of 12 scans
  now reports `DEP-crypto-js-package.json` and `DEP-node-forge-package.json`.
  A post-quantum library lost to a quantum-vulnerable one: a go.mod requiring
  `github.com/cloudflare/circl` and `github.com/go-jose/go-jose/v4` reported
  only `DEP-go-jose-go.mod`. It now also reports `DEP-circl-go.mod`, and its
  JSON `migrationScore` moves from score 0, level `CRITICAL`, to score 50,
  level `MEDIUM`. A library named twice in one manifest is still one finding,
  as in a `requirements.txt` that lists `cryptography==41.0.0` on two lines,
  or a go.mod that names circl under `require` and in a `replace` line. A
  baseline saved before this change does not hold the libraries that were
  dropped: with the JSON report of the `requirements.txt` scan above, saved
  before this change, as the baseline, `scan --baseline` reports
  `DEP-PyCryptodome-requirements.txt` as its one finding, and
  `gate --fail-on medium --baseline` exits 1, where it exited 0.
- **A dependency manifest the scanner has no reader for is now named in the
  report.** `build.gradle`, `build.gradle.kts`, `Pipfile`, `composer.json`,
  `packages.config`, `nuget.config` and `go.sum` are classed as dependency
  manifests, so their lines are not searched, but the scanner has no reader
  for them, and the report had no finding and no notice for such a file while
  counting it in the `Scanned:` line and in `filesScanned`. A directory
  holding only a `build.gradle` that declares
  `implementation 'org.bouncycastle:bcprov-jdk18on:1.77'` printed
  `Scanned:  1 files • 0 lines • 75 B` and `No cryptographic findings
  detected`, while the same dependency in a `pom.xml` reports
  `DEP-Bouncy Castle-pom.xml`. Such a file is now listed with the files that
  were not scanned, with the reason `dependency manifest: the scanner does not
  read this format`, in the text summary, under `skippedFiles` in JSON, and on
  stderr for JSON, SARIF, CSV and CBOM output, and the text summary adds
  `Check the dependency manifests for cryptography libraries by hand.` It is
  left out of the `Scanned:` line, `filesScanned`, `bytesScanned` and
  `languageStats`. Findings do not change, and for a file in a scanned
  directory neither does the exit code, with or without `--fail-on`. A Go
  module's `go.sum` is listed this way too; the `go.mod`
  beside it is read as before. The README, the how-it-works page and the
  roadmap said dependency scanning covered 20+ package managers; they now
  name the seven manifests a scan reads: `package.json`, `requirements.txt`,
  `pyproject.toml`, `go.mod`, `pom.xml`, `Cargo.toml` and `Gemfile`.
- **A package.json key is read as `dependencies` or `devDependencies` only
  when it is written that way.** The scanner matched the two keys without
  regard to case, which npm 11.20.0 does not do. A directory holding only a
  package.json made of
  `{"name": "fixture", "version": "1.0.0", "dependencies": {"crypto-js": "^4.2.0"}, "DevDependencies": "none"}`
  and a newline, where `npm pkg get dependencies` prints `crypto-js`, had no
  finding and no notice, because the value under `DevDependencies` could not
  be decoded. It now reports `DEP-crypto-js-package.json`. The `Scanned:`
  line, `1 files • 0 lines • 108 B`, and the exit code of `gate`, 0, do not
  change. A package.json whose only list is under `Dependencies`, where
  `npm pkg get dependencies` prints `{}`, reported
  `DEP-crypto-js-package.json`; it now reports no finding. When a
  package.json repeats the `dependencies` key, `ScanDependencies` in
  `pkg/analyzer` now reads the last list, as `npm pkg get dependencies`
  prints it, where it read the packages under both copies.
- **The text report lists "Categories Found" in a stable order.** The block
  was rendered from a map, and six text scans of `crypto-samples` printed it
  in six orders. It now lists the category with the most findings first, and
  categories with the same count in name order, so six text scans of
  `crypto-samples` from the same build print it identically. Six text
  reports of `crypto-samples` run with `--stream=false` are identical apart
  from their Time, Duration and Speed lines.
- **`scan` flags that were parsed and ignored now work, or say that they have
  no effect.**
  Their help text said so, and a flag that parses and does nothing is a dead
  end in the one place meant to unblock the user. `--max-depth` limits the
  walk: `--max-depth 1` scans only the files directly in the target, `2` adds
  the files in its subdirectories, and so on. `--context` sets how many
  source lines a finding keeps before and after its match, in the text report
  and in `sourceContext` of the JSON report; the default is still 3, and
  `--context 0` keeps the matched line alone. `--group-by` groups by `file`.
  The values `severity`, `category` and `quantum` still run the same scan as
  before, and one line on standard error says that they have no effect. So
  does `--git-history`: the scan reads the working tree. Neither is in the
  help any more. `--group-by` rejects any other value before anything is
  scanned. `--progress` was parsed and ignored as well, with no note
  in its help: the progress line appeared on a terminal after every 50 files
  whether or not the flag was given. It is now printed only with `-p` or
  `--progress`, for text output on a terminal, at the first file scanned and
  then every 50 files. A negative `--max-depth` or `--context` is rejected.
  A test scans a small tree with and without each flag in the help and fails
  when the report, exit code and error are the same, so a flag cannot be
  listed without an effect. In the `scanner` package, `Config` gains
  `ContextLines`, and `ScanGitHistory`, which nothing reads, is marked
  deprecated; a `Config` built without `ContextLines` keeps only the matched
  line.
- **The `pqc` text view names the files the scan did not read.** In 1.5.0 it
  said nothing of files that could not be analyzed, files skipped as minified or
  `node_modules` directories. It now lists them as the scan report does.
- **A named pipe in the scanned directory no longer holds up the scan.** A
  named pipe is read when a program writes to it, so a scan that met one
  waited and did not end. A named pipe, a socket or a device in the scanned
  directory is no longer opened. It is listed with the files that were not
  scanned, as `named pipe, socket or device`.
- **With `--output`, the screen says what a text report lists as not
  scanned.** It said `Scan complete` and where the report was written, while
  only the report named the files and directories that were not analyzed or not
  scanned. The lists now go to stderr as well, as they do for the other
  formats.
- **A scan does not search what it prints.** With standard output sent to a
  file in the scanned directory, as in `cryptoscan scan . > scan.log`, 1.5.0
  read that file while it grew and reported findings in it: between 385 and
  400 of them in a directory of 400 files with one finding each, and the number
  changed from run to run. A scan now reads what the file held when the run
  began. It cannot tell when its output goes through `tee`, so save that
  outside the scanned directory.
- **A pattern that is a file's own name matches that file.** Some tools name
  files with brackets, as in `app/[id]/page.js`, and a pattern reads brackets
  as a set of characters: `--exclude "[id].js"` left out `i.js` and `d.js`, and
  not `[id].js`. A pattern that is the name itself, or the file's path as seen
  from the scanned directory, now matches it as well, in `--include`,
  `--exclude` and `ignore.files`.
- **`--include` takes a directory or a path.** A pattern was compared with file
  names only, so `cryptoscan scan . --include "src/*"` scanned no file and
  exited 0, and so did `src`, `src/app.py` and `**/*.py`. A pattern now follows
  the rules of `--exclude`: `src/*` is the directory `src` with everything in
  it, `src/app.py` is that file, as seen from the scanned directory, and a
  pattern without `/` is a name at any depth. A pattern that has a wildcard and
  no `/`, such as `*.js`, still matches file names only, so that it does not
  bring in everything in a directory named `next.js`. Upgrading: a pattern
  without a wildcard, such as `--include src`, now also brings in the files in
  every directory of that name.
- **The line `Scan complete` says when a file could not be analyzed.** On a
  terminal it had a green check mark above a report that listed a file the scan
  could not read. It now reads, for example,
  `Scan complete, but 1 file could not be analyzed`, and has no check mark.

### Documentation

- **The whole-word limitation in the README, `docs/how-it-works.md` and
  `cryptoscan scan --help` names the patterns it applies to.** The three
  texts said that detection matches whole words, so a compound identifier
  such as `RSAPrivateKey` is not matched, while some patterns match inside a
  longer word: a file holding `resp = client.get(url, ssl_verify=False)`
  gets a CERT-VALIDATION-BYPASS-001 finding whose match is `verify=False`.
  They now say that the RSA-001 and AES-001 patterns match whole words only,
  give CERT-VALIDATION-BYPASS-001 and RNG-WEAK-001, which matches `key`
  inside `apiKey`, as patterns that match inside a longer word, and point to
  `cryptoscan patterns list --format json` for each pattern's regular
  expression. `TestWholeWordSentencesNameWholeWordPatterns` in
  `internal/cli` fails when a sentence about whole words in one of the three
  texts names no pattern ID, or names a pattern whose expression can start
  or end inside a word.
- **The README and `docs/how-it-works.md` point to `cryptoscan patterns list`
  for the full pattern list.** Both said every pattern is in `PATTERNS.md`,
  whose tables list 89 pattern IDs: 14 of them are IDs the matcher does not
  define, and 19 IDs the matcher defines are missing. `PATTERNS.md` now says
  that its tables are written by hand and that the command shows what a scan
  runs. `docs/commands.md` lists the `patterns` commands and their flags.

## [1.5.0] - 2026-10-18

### Added

- **The scan summary counts findings by context.** Text output has a
  "Findings by context:" block after the severity breakdown, with one line per
  kind and the number reported or withheld. The kinds are the rules that
  decide a match's context: `operational` for code that uses the algorithm,
  `comment`, `log-message` and `url-or-path` for the narrative rules that
  withhold text naming it, and `key-material` and `dependency` for findings
  those rules never apply to. The counts cover the whole scan, withheld
  findings included, so they are the same with or without
  `--include-narrative` and add up to `totalFindings` plus
  `narrativeSuppressedCount`. JSON output carries them as `summary.byEvidence`.
  Context is decided by the scanner's rules, not by a model. SARIF and CSV
  output are unchanged. When `--baseline` is used, the summary is rebuilt from
  the new findings only and `byEvidence` is `null`, as
  `narrativeSuppressedCount` is `0` there today.
- **The text footer links the QRAMM quick assessment.** A line after the QRAMM
  Toolkit link points to https://qramm.org/quick-assessment.html, which
  assesses an organisation rather than one repository.
- **`cryptoscan cbom <path or URL>`** writes a CycloneDX 1.6 Cryptographic
  Bill of Materials. It runs the same scan as `scan --format cbom`, writes the
  JSON to standard output or to `-o <file>`, and prints nothing else to
  standard output. It exits 0 whatever it finds, because an inventory is not a
  verdict, and non-zero only when the scan or the write fails. `--fail-on` is
  not offered. A baseline or minimum severity set in `.cryptoscan.yaml` does
  not filter the CBOM; ignore rules still apply.
- **`cryptoscan gate <path or URL>`** fails a build when findings reach a
  severity. It runs the same scan as `scan --fail-on high`, prints the text,
  JSON or SARIF report, and exits 1 when any finding is at or above
  `--fail-on`. The default threshold is `high`, where `scan` on its own fails
  only on CRITICAL; at that default `scan` lets HIGH findings such as RSA-2048
  key generation through. A `failOn` in `.cryptoscan.yaml` applies when
  `--fail-on` is not given. `--baseline`, `--ignore`, `--ignore-category`,
  `--config` and `--no-color` work as they do on `scan`.
- **`cryptoscan pqc <path or URL>`** shows post-quantum readiness. It lists
  the post-quantum algorithms found (ML-KEM, ML-DSA, SLH-DSA, FN-DSA, XMSS,
  LMS and post-quantum library imports, each with a count and up to three
  `file:line` locations), the hybrid constructions found, and the
  quantum-vulnerable algorithms with a count each, then the migration score
  line and the QRAMM Dimension 1 practice levels as the `scan` report prints
  them. Quantum-safe findings are always included, so its score can differ
  from the score of a default `scan`. `--format json` writes `tool`,
  `migrationScore` and `pqcFindings`, the findings whose IDs start with
  `PQC-` or `HYBRID-`. It exits 0 whatever it finds, and non-zero only when
  the scan fails. A baseline or minimum severity set in `.cryptoscan.yaml`
  does not filter the view; ignore rules still apply. `--no-color` works as it
  does on `scan`.

Adding `cbom`, `gate` and `pqc` removed or renamed no `scan` flag and did not
change how `scan` decides its exit code.

- **Reports name the config file they applied and count what it removed.**
  Without `--config`, the scanner applies the first config file it finds in
  the scan target or in any directory above it. Its ignore rules,
  `minSeverity` and `baseline` could remove every finding, and the text
  report then printed `Total Findings: 0` and a check mark with no mention of
  the file. The text report now names the file, says whether it was found
  above the scan target, and lists how many findings each of
  `ignore.patterns`, `ignore.categories`, `minSeverity` and `baseline` removed
  and how many files and directories `ignore.files` kept out of the scan.
  When the file removed findings and none are left, the line
  `No findings reported: the config file removed N findings` replaces
  `No cryptographic findings detected`. JSON output carries the same record
  in a `config` object, and SARIF output in `runs[0].invocations`. Tests
  check, for `ignore.patterns`, `ignore.categories` and `minSeverity`, that
  the count equals the number of findings a scan without the file reports in
  addition, after deduplication.

  The exit code is unchanged: with `--fail-on low`, a tree whose config file
  ignores every pattern still exits 0.

- **`--no-config`** runs the scan on command-line options alone, ignoring any
  config file. It cannot be combined with `--config`.

### Fixed

- **SARIF rules are listed in a stable order.** `runs[0].tool.driver.rules`
  was listed in a different order on each run of an unchanged tree. Rules are
  now written in the order of their first result, so two SARIF files of
  `crypto-samples` from the same build are byte-identical.

- **`cryptoscan --version` works.** It printed `Error: unknown flag: --version`.
  It now prints the same text as `cryptoscan version`, and `-v` is its short
  form on the top-level command. `cryptoscan scan -v` still means `--verbose`.

- **Runtime errors print one next step instead of the usage block.** Scanning a
  missing path, passing a `--config` or `--baseline` file that does not exist,
  or writing `--output` into a folder that does not exist printed the error
  followed by the full usage and flag list. Each now prints the `Error:` line
  and one line saying what to check. A mistake on the command line itself,
  such as a missing argument or an unknown flag, still prints the usage block.
  Exit codes are unchanged.

- **A failed clone says what went wrong.** Scanning a repository URL that git
  could not clone printed `git clone failed: exit status 128`. It now prints
  `repository not found or not accessible (git clone: exit status 128)` and
  suggests checking the URL. When git is not installed, the error says
  `git is required to scan a repository URL`.

- **A line with certain Unicode letters stopped the whole scan.**
  `IsURLOrPath` and `IsVariableOrFunctionName` found the match in a lowercased
  copy of the line and then sliced the original line at that position. U+023A
  and U+023E are two bytes long and lowercase to three-byte letters, so the
  line `var s = "` followed by four U+023A letters and `"; _ = rsa` made
  `cryptoscan scan` exit 2 with `slice bounds out of range` and write no
  report. Where the position stayed inside the line, the checks read the wrong
  bytes: with one U+023A first, `= rsa` was treated as part of an identifier
  and `rsa.pem` was not treated as a file name. The inline ignore parser had
  the same defect: one U+023A before `cryptoscan:ignore` panicked, and with two
  of them `cryptoscan:ignore RSA-*` was read as `SA-*` and did not suppress the
  finding. These positions are now found in a lowercased copy that keeps the
  byte offsets of the original line, and the line above reports its `rsa`
  finding.
- **An internal error in one file ended the run for every file.** The scanner
  now recovers, finishes the other files, and reports the file as not
  analyzed: under `unanalyzedFiles` in JSON (with the line it stopped at and
  the error), in the text summary, and as an error-level
  `toolExecutionNotifications` entry in SARIF. For JSON, SARIF, CSV and CBOM
  output the files are also named on stderr. With `--fail-on` set, an
  unanalyzed file makes the scan exit 1, since its findings may be incomplete.
  Without `--fail-on` the exit code does not change. JSON reports now carry
  `unanalyzedFiles` on every scan, as an empty array when every file was
  analyzed.

- **An auto-detected config file that is not valid YAML now prints a
  warning.** The file is still not applied, and stderr now carries a line
  naming its path and the parse error. Before, nothing was printed. A file
  passed with `--config` still stops the scan with an error.

- **`--exclude "vendor/*"` skipped the subdirectories of `vendor/` but scanned
  the files directly in it, and the default excludes did the same.** A
  directory was skipped when a pattern matched its name or its path from the
  scan root, while a file was tested by its name alone, so `vendor/*` matched
  `vendor/lib2` and never `vendor/direct.go`. On a tree with
  `vendor/direct.go`, `vendor/lib2/nested.go` and `src/app.go`, 1.4.0 reported
  findings in `src/app.go` and `vendor/direct.go` and nothing from
  `nested.go`; this release reports `src/app.go` alone. The example in
  `cryptoscan scan --help`, `--exclude "vendor/*,test/*"`, and the README
  example `--exclude "vendor/*,node_modules/*,*_test.go"` therefore still
  scanned the files at the top of `vendor/` and `test/`; only base-name
  patterns such as `*_test.go` or `vendor` worked as intended. The
  `ignore.files` list in `.cryptoscan.yaml` had the same problem.

  Patterns are now matched against the path from the scan root, for files and
  directories alike:
  - A pattern without `/` matches a file or directory name at any depth
    (`vendor`, `*_test.go`).
  - A pattern ending in `/*` or `/**` skips that directory and everything in
    it (`vendor/*`, `src/generated/*`). When the part before `/*` has no other
    `/`, it matches a directory at any depth. A trailing `/` works the same
    way, and a leading `./` is ignored.
  - Any other pattern is matched against the path from the scan root, and a
    directory it matches is skipped with its contents (`src/*.pb.go`).

  `cryptoscan scan --help` states these rules under `--exclude`, and the same
  rules apply to `ignore.files`. `--include` is unchanged and still matches
  file names only.

  **This changes default coverage.** The scan command always adds `vendor/*`,
  `venv/*`, `.venv/*` and `target/*` to the exclude list, and until now those
  four skipped only the subdirectories of such a directory at the top of the
  scan target, so the files directly in it were scanned. Directories named
  `vendor`, `venv`, `.venv` or `target`, at any depth, are no longer scanned
  by default, so a repository with vendored dependencies, a virtual
  environment, or Maven or Cargo build output in its tree reports fewer
  findings than before. To scan one of them, pass it as the target, for
  example `cryptoscan scan ./vendor`. The other default directory excludes
  (`.git`, `.svn`, `.hg`, `node_modules`, `__pycache__`, `dist`, `build`)
  were already skipped by name and behave as before. The default patterns
  skip directories only: a file named `build` or `target` is not excluded.

- **Every finding now says how to check it and what to change.** Each finding
  in the text report has a `Verify:` line with a command that prints the
  matched line (`sed -n '96p' <file>`, using the path the finding prints, or a
  `grep` of the manifest for a dependency), and a `Fix:` line with one change
  for that algorithm in that language, for example
  `Replace MessageDigest.getInstance("MD5") with MessageDigest.getInstance("SHA-256")`.
  Where no language-specific text exists, the pattern's remediation sentence
  is the fix, and it is no longer printed twice. `--group-by file` prints both
  lines, and JSON findings carry them in the new `verify` and `fix` fields.
  SARIF output is unchanged. CSV output has no new column; its rows carry the
  new Impact and Effort text (on `crypto-samples`, 109 of the 110 rows differ
  from 1.4.0, all of them in those two columns only).

- **Effort no longer says "Assessment needed".** On `crypto-samples/`, 65 of
  the 110 findings ended in that placeholder. Effort now comes from the
  remediation engine for the algorithms it covers: `Low` for MD5 and SHA-1,
  `Medium` for DES, 3DES, RC4 and Blowfish, and `Medium to High` for RSA,
  ECC, DSA and DH. Secrets, certificates and configuration findings keep
  their existing guidance. Every other finding has no Effort line, so
  category guesses such as "Algorithm replacement - medium effort" no longer
  appear on AES-GCM and other algorithms that need no replacement. ECC
  findings now get the same post-quantum remediation as RSA.

- **MD5, SHA-1, DES, 3DES, RC4 and Blowfish findings name the attack that
  breaks them today.** Their Impact line said "Data protected by this
  algorithm is vulnerable to harvest-now-decrypt-later attacks" or warned
  about future quantum computers. These algorithms are already broken
  without one, so the line now reads, for example, "Broken by classical
  attacks today: its 56-bit key can be recovered by brute force, without a
  quantum computer." RSA, ECC, DH and DSA keep the harvest-now-decrypt-later
  wording. Severity, quantum risk, scores and exit codes are unchanged.

- **The text report gives one count for a scan.** The line printed when the
  scan finishes counted every match as it was listed, before matches of the
  same kind on the same line were merged and before a baseline was applied,
  so it said `121 findings` above a report that said `Total Findings: 110`.
  It now leads with the number the report counts, and when the numbered list
  above it is longer it says why: `The list above has 121 matches.`, then how
  many repeat a match on the same line and how many are already in the
  baseline.

  The INVENTORY box and the Quantum Risk Assessment group the same findings
  by different fields, so their rows differ (`Safe (PQC): 32` against
  `SAFE 35` on `crypto-samples`). Each now names the field it groups by, the
  Quantum Risk Assessment prints a total, and both totals equal
  `Total Findings`. A finding whose quantum risk is not one of the printed
  rows is counted as `UNKNOWN` rather than left out. Tests scan
  `crypto-samples` and check that the text breakdowns add up to
  `Total Findings`, and that `summary.totalFindings`, the number of
  `findings` and `migrationScore.totalCount` in the JSON output are equal.

- **An unknown `--format`, `--fail-on` or `--min-severity` value is now an
  error.** Before, `--format xml` printed the text report, and an unknown
  severity such as `--fail-on hihg` or `--min-severity extreme` was read as
  `info`: `--fail-on` then failed the build on every finding with no message,
  and `--min-severity` reported everything. `--format jsn -o report.json`
  wrote the text report into a `.json` file. The scan now stops before
  scanning or writing anything, prints
  `Error: unknown --format "xml" (valid: text, json, csv, sarif, cbom)` and
  exits 1, the same exit code as an unknown flag. The `format`, `failOn` and
  `minSeverity` settings in `.cryptoscan.yaml` are checked the same way, and
  the error names the config file. Values are matched without regard to case,
  so `--fail-on HIGH` and `--format JSON` both work; before, `--format JSON`
  also fell back to the text report. The flag help and the error message are
  built from the same list of accepted values, and `cryptoscan scan --help`
  now describes the `csv` format, which it left out.

- **A project using hybrid post-quantum key exchange was told it had none.**
  The recommendation `No quantum-safe algorithms detected. Begin PQC adoption
  planning.` was printed whenever no fully post-quantum finding was present,
  even when the inventory listed hybrid findings. It now prints only when the
  scan finds neither.

- **A scan target inside a `docs` directory reported nothing.** The path rules
  that keep documentation, build output and test code out of the report were
  tested against the absolute path of each file, so directories above the scan
  target counted. A checkout under `~/work/docs/myproject` scanned 0 files and
  exited 0, and one under `~/work/api-docs/` read every file and then discarded
  every finding. This was listed as a known limitation in 1.4.0.

  The rules now test only the path relative to the scan target, at one point
  that every rule uses:
  - which files are read (documentation directories such as `docs/`, `doc/`,
    `documentation/` and `wiki/`);
  - which directories are walked (`build/`, `dist/`, `bin/`, `target/site/`
    and the rest of the built-in list);
  - which findings are discarded (names such as `api-docs` and `user_docs`);
  - how a file is classified, so a target under a `test/` directory is no
    longer reported with test-file severity.

  The same names inside the scan target are excluded as before. Two results
  change as a consequence, and both are intended:
  - The scan target itself is never skipped by the built-in directory list, so
    `cryptoscan scan ./build` or `cryptoscan scan ./examples` now scans that
    directory instead of reporting 0 files. `--exclude` patterns still apply
    to it.
  - The result no longer depends on how the target path is written. Scanning
    `.` used to include a top-level `docs/` directory that scanning the same
    tree by its absolute path left out. Both now leave it out.

- **`--baseline` reported reviewed findings as new on another checkout.** Each
  baseline entry was matched on the file's absolute path and the finding's line
  number. A copy of the same repository at another path, which is what every CI
  runner sees, or one line added above a reviewed finding made it read as new,
  so `--baseline baseline.json --fail-on high` exited 1 with no new
  cryptography. The CI recipe in the README uses `--baseline` and inherited
  this.

  A finding now matches a baseline entry on its path relative to the scanned
  tree, the pattern that found it, and the text of its line with runs of
  whitespace collapsed. The line number is no longer part of the match. Each
  entry covers one finding, so a second copy of a reviewed line is reported as
  new. JSON reports now record the scanned directory as `metadata.scanRoot`,
  which is what makes a saved report portable.

  Baselines written by 1.4.0 keep working for this release. They do not record
  `metadata.scanRoot`, so an absolute `scanTarget` is used as the root, and a
  relative one such as `.` is worked out from the paths the current scan
  reports. Regenerate the baseline once with this release so it records the
  root directly. The fallback is planned for removal in the next release.

### Changed

- **The migration readiness score now says how it was computed.** The text
  report prints a Method line directly under the score with the scan's own
  counts, for example `Method: (safe 32 + 0.8 x hybrid 3 + 0.3 x partial 23)
  / 110 findings, as a percentage. Every finding counts once; test and example
  files count the same as production code.` When findings sit in a directory
  named `test`, `tests`, `__tests__`, `spec` or `specs` below the scanned
  directory, a second line says how many, for example `3 of 6 findings are in
  test directories.` JSON output carries the same text as
  `migrationScore.method` and the count as
  `migrationScore.testDirectoryFindings`. The formula, weights and levels are
  unchanged, and CBOM and SARIF output are unchanged.

### Documentation

- **The CBOM fields are documented, and a test keeps the page accurate.**
  `docs/cbom-fields.md` lists every field the CBOM output writes, the line in
  the reporter that sets it and its CycloneDX 1.6 definition, and maps the
  output to the 2021 NTIA minimum elements for an SBOM. Supplier, component
  version and dependency relationships are not written today, and the page
  says so and names the follow-up work for each. The page also records that
  certificate and TLS findings carry no `certificateProperties` or
  `protocolProperties` yet.

  `pkg/reporter/cbom_fields_test.go` runs the real scanner over a small
  fixture, generates a CBOM, and fails if the page marks a field as written
  that the CBOM does not contain, or as not written when it does. CISA and
  NIST have not yet published minimum elements for a CBOM; the page is where
  CryptoScan will track them once they do.

- **The Scan flags table and the pattern count match the code, and tests
  check both.** The `-e, --exclude` row of the Scan flags table in
  `docs/commands.md` now carries the text `cryptoscan scan --help` prints,
  and `internal/cli/commands_doc_test.go` fails when a row of the Scan flags
  tables differs from the help. `PATTERNS.md` and `docs/how-it-works.md`
  said 90+ and 100+ patterns; both now say 90, and
  `pkg/patterns/patterns_doc_test.go` fails when either differs from the
  number of pattern IDs the matcher defines. The notes on invalid `--fail-on`
  values and malformed config files say they apply before 1.5.0 rather than
  naming 1.4.0 alone. The SARIF rule ID note in `docs/ci.md` no longer names
  a release, and it now says that a dismissal is lost when a result's line
  moves, where it said a dismissal does not carry across runs.
  `docs/roadmap.md` marks the language-specific remediation engine as done.

- **The README says how to build a working binary on macOS 26.** On an
  Apple silicon Mac running macOS 26, the README's build-from-source block run
  with Go 1.21 or 1.22 builds a binary that stops at launch with `missing
  LC_UUID load command`. The section now says so and gives two ways to build
  one that starts: Go 1.23 or later, or `CGO_ENABLED=0`, the setting the
  release binaries are built with.

- **The README's sample output is regenerated and checked by a test.** The
  block under "What `cryptoscan scan crypto-samples` prints" and the capture
  behind it, `docs/captures/scan-crypto-samples.txt`, were made with release
  1.4.0 and still showed `Scan complete: 121 findings` and an `INVENTORY` row
  without its label. Both are regenerated from a scan of this release.
  `TestReadmeExcerptIsCurrent` in `internal/cli` scans `crypto-samples` and
  fails when a line the README shows is no longer printed, and with
  `-update-capture=<directory>` it rewrites the capture, its metadata file and
  the README block from one scan. `TestReadmeExcerptMatchesCapture` fails
  when the three disagree.

### Known limitations

- A scan target containing no cryptography reports a migration readiness of
  `0.0% [CRITICAL]`. Nothing was measured, so the number describes an absence
  of evidence rather than a risk. The Method line under the score reads
  `No findings to score, so the score is 0.`

- SARIF `ruleId` values are unique per occurrence rather than per pattern.
  Each carries the line and column of its match, such as `MD5-001-96-8` for
  the pattern `MD5-001`, and the 110 results for `crypto-samples/` carry 110
  rule IDs. GitHub Code Scanning therefore cannot group results by pattern,
  and a result whose line moves gets a new rule ID, so its dismissal does not
  follow it.

- **DSA is not detected.** Standalone DSA key generation, such as
  `DSA.generate(2048)`, matches no pattern under any combination of flags, so
  a codebase using DSA is not told that it is quantum vulnerable. Detection
  also matches whole words only, so compound identifiers such as
  `RSAPrivateKey` and `AESCipher` are not matched.

- **Four flags are accepted and ignored:** `--context`, `--max-depth`,
  `--git-history`, and `--group-by` for the values `severity`, `category` and
  `quantum`. Their help text says so. `--group-by file` works.

- **Two text reports of an unchanged tree can differ beyond their timing
  lines.** The findings listed while the scan runs appear in the order the
  parallel workers find them, and the "Categories Found" block is rendered
  from a map: six runs on `crypto-samples/` listed the findings in six
  orders, and ten runs printed "Categories Found" in ten. With
  `--stream=false`, only the "Categories Found" order and the timing lines
  change. To compare runs, use `--format json`, which lists the findings in
  the same order on every run.

- **A file the scanner cannot read is skipped silently.** A file without read
  permission in the scanned tree produces no warning, nothing on stderr and
  no `unanalyzedFiles` entry, so `--fail-on` does not fail the scan for it: a
  tree whose only MD5 call sits in such a file exits 0 with `--fail-on low`.
  The only sign is that the file is left out of the `Scanned:` count and of
  `filesScanned` in JSON.

## [1.4.0] - 2026-07-28

### Fixed

- **Operational crypto was silently dropped by the noise filter.** The scanner
  decided whether a match was low-value by testing the whole source line
  against a list of about a hundred substrings, and dropped the finding on any
  hit. Three of those entries matched ordinary code:
  - `".md"`, intended for Markdown filenames, matched every `.md5(` in the
    corpus. `a.md5(b)`, `hashlib.md5(b"a")` and
    `return hashlib.md5(data).hexdigest()` all reported zero findings.
  - `"cipher ="` matched `Cipher cipher = Cipher.getInstance("DES")`, the
    conventional way to name a `javax.crypto.Cipher`.
  - `"const "` matched `const cipher = crypto.createCipheriv(...)`, which
    `prefer-const` makes the idiomatic form in JavaScript.

  The heuristic has been replaced by an evidence classifier anchored to the
  position of the match. The classifier asks whether the token is part of an
  operation *before* it applies any noise heuristic, so a call, a member
  access, an import or an argument to a crypto factory is always reported,
  whatever else appears on the line.

  That ordering is the safety property, and getting it wrong is subtle. An
  intermediate version of this change ran the log, comment and path rules
  first, which reintroduced the same defect class through a different door: a
  variable named `outputs` (containing `puts `) hid
  `Cipher.getInstance("RC4")`, a `z--` decrement hid a DES cipher in Java,
  `gpg --cipher-algo 3DES` read as a comment, and adding a fifth entry to an
  `sshd_config` `MACs` line took the file from three findings to zero. All of
  those are now regression tests.

- **No rule classifies by vocabulary any more.** Two heuristics judged a match
  by the words around it, and both were false-negative generators that took
  three revisions to stop tuning and simply remove:

  - A quoted string of three or more words counted as prose. A quoted string is
    where configuration lives, so this hid
    `db.Exec("ALTER SYSTEM SET password_encryption TO 'md5'")`,
    `props.put("jdk.tls.client.cipherSuites", "RC4 and DES ...")`,
    `conf.set("hive.ssl.ciphers", "DES-CBC3-SHA and RC4-MD5 for all peers")`
    and nine other real settings.
  - A leading `description:` or `title:` owned the rest of its line, losing a
    CRITICAL finding to every key that was not on the list: `note:`, then
    `"title" :` with a space, then `:title =>`, then `ssl-title:`.

  What remains is structural. A match is withheld only when it belongs to a
  logging or error call, sits in a comment in a language that has that comment
  marker, or is inside a URL or document path. Suppressing a description field
  now needs no rule at all, because it is simply reported.

- **Declared cryptographic configuration is reported, whatever the key is
  called.** `cipher: DES-CBC`, `note: DES-CBC` and `usage: DES-CBC` are the
  same finding. An intermediate version treated `note`, `remarks`, `comment`,
  `help`, `usage` and `example` as documentation labels, which meant renaming
  a config key by one word hid a CRITICAL DES finding and flipped
  `--fail-on critical` from exit 1 to exit 0. Also `cipher: DES-CBC`,
  `MACs hmac-md5 ...`, `SSLProtocol +SSLv3` and `ssh-keygen -t rsa -b 1024`
  are findings. For a cryptographic inventory a declared algorithm *is* the
  inventory, and an Apache config enabling SSLv3 must fail
  `--fail-on critical`. Scanning a repository that ships cryptographic
  reference data will now report a finding per row; use `--exclude`.

- **Suppression is counted and recoverable.** Findings held back as prose, log
  output, comments, URLs or documentation labels are reported as a count in the
  scan summary, and `--include-narrative` (also covered by `--verbose`) shows
  them. The count is computed after deduplication, so it is exactly the number
  of findings the flag adds, and the default report is a strict subset of what
  the flag shows: deduplication now prefers an operational match over a
  narrative one at the same location, so enabling the flag can only add.
  Detected key material is never held back, since a private key in a comment is
  still an exposed private key.

- **`cryptoscan:ignore` no longer blinds the following line.** A trailing
  directive suppressed both its own line and the next one. A directive now
  applies to its own line unless it says `cryptoscan:ignore-next-line`.

- **Go DES usage was undetectable.** `des.NewCipher` and
  `des.NewTripleDESCipher` are the Go standard library's only DES constructors
  and no pattern matched them.

- **Every output surface reported a different version.** One binary reported
  `1.4.0` from the `version` command, `1.0.0` in SARIF, `1.1.0` in CBOM, and no
  version at all in JSON. A CBOM naming the wrong producer is a false
  provenance record. All surfaces now read `pkg/version`, and JSON carries a
  `tool` object.

- **Finding order was nondeterministic.** Results were built by ranging over a
  map, so two scans of an unchanged tree emitted the same findings in a
  different order. This broke diffable CI output, golden-file tests and
  reproducible CBOMs. The findings themselves are now in a stable order in
  every format, verified over repeated runs. The text report's "Categories
  Found" summary block is a separate map and is still nondeterministic; see
  the known limitations below.

### Added

- `--include-narrative` flag to show algorithm mentions held back as text.
- `tool` object in JSON output, carrying the scanner name and version.
- `narrativeSuppressedCount` in the scan summary.

### Known limitations

- **A `docs` directory anywhere in the absolute path of the scan target
  suppresses the scan.** The file filter tests the absolute path rather than
  the path relative to the scan target, so a checkout under, for example,
  `~/work/docs/myproject` reports `Scanned: 0 files` and exits 0. A `-docs`
  suffix anywhere in the path (`api-docs`, `user-docs`) is a second, separate
  case: the files are read, and every finding is then discarded. Both are
  present in 1.3.0 as well and are not introduced by this release. Until this
  is fixed, check the `Scanned:` line, or the `filesScanned` field in JSON
  output, against the number of files you expect. A fix is planned for 1.4.1.

- Invalid values for `--format`, `--min-severity` and `--fail-on` are accepted
  silently and the scan falls back to the text report. A typo in a CI pipeline
  therefore uploads a text file where a machine format was intended, and the
  job still passes. Also present in 1.3.0.

- A scan target containing no cryptography reports a migration readiness of
  `0.0% [CRITICAL]`. Nothing was measured, so the number describes an absence
  of evidence rather than a risk. The recommendations printed underneath state
  this correctly.

- SARIF `ruleId` values are unique per occurrence rather than per pattern, so
  GitHub Code Scanning cannot group results and a dismissal does not carry
  across runs. The same ids do not match the pattern ids `--ignore` accepts.

- **DSA is not detected.** Standalone DSA key generation, such as
  `DSA.generate(2048)`, matches no pattern under any combination of flags, so
  a codebase using DSA is not told that it is quantum vulnerable. The help
  text used to claim DSA support and no longer does. Detection also matches
  whole words only, so compound identifiers such as `RSAPrivateKey` and
  `AESCipher` are not matched.

- **Four flags are accepted and ignored:** `--context`, `--max-depth`,
  `--git-history`, and `--group-by` for the values `severity`, `category` and
  `quantum`. Their help text now says so. `--group-by file` works.

- **The text report's summary blocks are not reproducible.** The findings are
  in a stable order, but "Categories Found" is rendered from a map, so
  `cryptoscan scan . > report.txt` differs between two runs of an unchanged
  tree. Use `--format json` for anything you intend to diff. Also present in
  1.3.0.

- **A file the scanner cannot read is skipped silently.** An unreadable file
  in a scanned tree produces no warning, nothing on stderr, and exit 0, so the
  scan reports a clean result for code it never examined. Also present in
  1.3.0.

- **A malformed auto-detected `.cryptoscan.yaml` is ignored silently,** so
  suppression rules a user believes are active may not be. The same file
  passed explicitly with `--config` fails with a clear error.

- The text report's streaming line and its final total disagree, because
  deduplication happens after streaming. The final total is the correct one
  and is what every machine-readable format reports.

## [1.3.0]

See the [release notes](https://github.com/csnp/cryptoscan/releases) for
versions 1.3.0 and earlier.
