# CBOM fields

This page lists every field that `cryptoscan scan <path> --format cbom` writes,
the line in `pkg/reporter/cbom.go` that sets it, and how the output lines up
with the NTIA minimum elements for a software bill of materials. It also lists
the CycloneDX 1.6 fields the reporter does not write yet, so you know what not
to expect in a CBOM from CryptoScan.

## How this page is checked

`pkg/reporter/cbom_fields_test.go` reads the tables on this page. It runs the
real scanner, with the default scan settings, over a small project that
produces algorithm, key material, certificate, TLS and hybrid findings,
generates a CBOM from the result, and then checks:

- every row marked `emitted` or `partial` has a non-empty value at its path in
  that CBOM;
- every row marked `not emitted` has no value there, so a change that starts
  writing a field also has to update its row.

A row that claims more than the reporter writes fails the test. To run it:

```bash
go test ./pkg/reporter -run 'CBOMFields|FieldsDocumented|OverclaimedField'
```

The CycloneDX enum and format checks for the values the reporter writes live in
`pkg/reporter/cbom_schema_test.go`. Neither test validates a whole CBOM against
the CycloneDX JSON schema.

## Reading the tables

| Status | Meaning |
|---|---|
| `emitted` | Written whenever the condition in the row holds. |
| `partial` | Written for some of the components it applies to. The row says which. |
| `not emitted` | Not written by any scan today. The row names a follow-up item from the list at the end. |

A path segment ending in `[]` means each element of that array. Line numbers
refer to `pkg/reporter/cbom.go` as of the change that last edited this page.

The CycloneDX 1.6 JSON reference shows the component definition once, inside
`metadata.tools`, and `metadata.component` and `components[]` use that same
definition. The links for their fields therefore point into the
`metadata.tools` section of the reference.

## Fields in the document and its metadata

| JSON path | Status | Written when | CycloneDX 1.6 | Set in `cbom.go` |
|---|---|---|---|---|
| `bomFormat` | emitted | Every CBOM. Value `CycloneDX`. | [bomFormat](https://cyclonedx.org/docs/1.6/json/#bomFormat) | 519 |
| `specVersion` | emitted | Every CBOM. Value `1.6`. | [specVersion](https://cyclonedx.org/docs/1.6/json/#specVersion) | 520 |
| `serialNumber` | emitted | Every CBOM. A random `urn:uuid` value, new on each run. | [serialNumber](https://cyclonedx.org/docs/1.6/json/#serialNumber) | 521, 690-698 |
| `version` | emitted | Every CBOM. Value `1`. | [version](https://cyclonedx.org/docs/1.6/json/#version) | 522 |
| `metadata.timestamp` | emitted | Every CBOM. The time of the run in UTC, RFC 3339. | [metadata.timestamp](https://cyclonedx.org/docs/1.6/json/#metadata_timestamp) | 524 |
| `metadata.tools[].vendor` | emitted | Every CBOM. Value `CSNP`. | [tools, legacy form](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i1_items_vendor) | 527 |
| `metadata.tools[].name` | emitted | Every CBOM. Value `CryptoScan`. | [tools, legacy form](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i1_items_name) | 528 |
| `metadata.tools[].version` | emitted | Every CBOM. The CryptoScan version. | [tools, legacy form](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i1_items_version) | 529 |
| `metadata.component.type` | emitted | Every CBOM. Value `file` for a single file, and `application` for a folder or a repository. | [type](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_type) | 532, 558-562 |
| `metadata.component.bom-ref` | emitted | Every CBOM. Value `scan-target`. | [bom-ref](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_bom-ref) | 532, 563 |
| `metadata.component.name` | emitted | Every CBOM. What was scanned: the last element of the path to the folder or file, or the repository's URL without a user name, a password, a query and a fragment. An address such as `git@example.com:team/app.git` is written as given. A target such as `.`, `..` or `src/..` has the name of the folder it stands for, and a root directory is `/`, or the drive on Windows, such as `C:`. The rest of the path is not written. | [name](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_name) | 532, 553, 564, 576-623 |
| `metadata.properties[].name` | emitted | When at least one finding was counted for the score. Two entries, `cryptoscan:migrationReadiness:score` and `cryptoscan:migrationReadiness:level`. | [metadata.properties](https://cyclonedx.org/docs/1.6/json/#metadata_properties) | 533, 634-635 |
| `metadata.properties[].value` | emitted | With the name. The migration readiness score, a percentage with one decimal and no percent sign, such as `37.5`, and its risk level, `CRITICAL`, `HIGH`, `MEDIUM` or `LOW`. | [metadata.properties](https://cyclonedx.org/docs/1.6/json/#metadata_properties) | 533, 634-635 |
| `metadata.authors` | not emitted | The person or organization that ran the scan is not recorded. See F7. | [metadata.authors](https://cyclonedx.org/docs/1.6/json/#metadata_authors) | not in the reporter |
| `metadata.manufacturer` | not emitted | See F7. | [metadata.manufacturer](https://cyclonedx.org/docs/1.6/json/#metadata_manufacturer) | not in the reporter |
| `services[]` | not emitted | Declared and never assigned. See F8. | [services](https://cyclonedx.org/docs/1.6/json/#services) | declared at 43 |
| `dependencies[]` | not emitted | The code links a hybrid construction to its parts only when the algorithm name carries both of them. No detection pattern produces such a name, so no dependency is written. See F3. | [dependencies](https://cyclonedx.org/docs/1.6/json/#dependencies) | 459-468, 498-516 |

The reporter writes `metadata.tools` in the legacy form, an array of vendor,
name and version. CycloneDX 1.6 still accepts that form and marks it
deprecated.

CycloneDX defines
[`metadata.component`](https://cyclonedx.org/docs/1.6/json/#metadata_component)
as the component that the BOM describes. A CBOM from CryptoScan 1.1.0 to 1.5.0
does not name the scanned folder, file or repository: its `metadata.component`
is the migration readiness score, as a `cryptographic-asset` named
`Cryptographic Inventory Summary`, and it has no `metadata.properties`.

## Fields on each component

| JSON path | Status | Written when | CycloneDX 1.6 | Set in `cbom.go` |
|---|---|---|---|---|
| `components[].type` | emitted | Every component. Value `cryptographic-asset`. | [type](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_type) | 410 |
| `components[].bom-ref` | emitted | Every component. `crypto-<name>-<n>`, unique within one CBOM. | [bom-ref](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_bom-ref) | 406, 411 |
| `components[].name` | emitted | Every component. The algorithm name, or the detection pattern's name when the finding names no algorithm, as for key material and certificates. A parameter set or key size the finding names is part of the name, as in `ML-KEM-1024`, `AES-256-GCM` and `RSA-1024`, and each is a component of its own. A protocol is a component per version, so two TLS components can share the name `TLS`. | [name](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_name) | 234-249, 403, 412 |
| `components[].description` | emitted | Every component. The detection pattern's description. | [description](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_description) | 413 |
| `components[].version` | not emitted | Declared and never assigned. See F2. | [version](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_version) | declared at 64 |
| `components[].supplier` | not emitted | See F2. | [supplier](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_supplier) | not in the reporter |
| `components[].cryptoProperties.assetType` | emitted | Every component. Findings in the `Certificate` category are written as `certificate`, findings in the `Secret Detection` category as `related-crypto-material`, findings in the `TLS/SSL` and `Deprecated Protocol` categories as `protocol`, and everything else as `algorithm`. A finding in the `Configuration`, `Library Import`, `PQC Library Import`, `Insecure Mode` or `Random Number Generation` category that names no algorithm, such as `Hardcoded Key Size`, `Post-Quantum Crypto Library`, `IV Derived From Key` or `Non-Cryptographic Random Number Generator`, is not a cryptographic asset and is not written as a component; the other formats still report it. A finding in one of those categories that names an algorithm, such as `AES-ECB` in `Insecure Mode`, is written. Findings in the `Trust` category are not written as components, whatever they name. | [assetType](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_cryptoProperties_assetType) | 397-402, 414-416, 165-211 |
| `components[].cryptoProperties.algorithmProperties.primitive` | emitted | Algorithm assets whose finding names an algorithm. AES-GCM and ChaCha20-Poly1305 are written as `ae`, the CycloneDX value for authenticated encryption. | [primitive](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_cryptoProperties_algorithmProperties_primitive) | 445-450, 316-375 |
| `components[].cryptoProperties.algorithmProperties.parameterSetIdentifier` | partial | Algorithm assets whose source line names one parameter set, AES key length or RSA key size: `1024` for `ML-KEM-1024`, `SHA2-128s` for `SLH-DSA-SHA2-128s`, `256` for `AES-256-GCM`, `2048` for `RSA-2048`. Omitted when the line names none, or more than one. A comment on the line is not read. See F6 for the sizes that are not read. | [parameterSetIdentifier](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_cryptoProperties_algorithmProperties_parameterSetIdentifier) | 449 |
| `components[].cryptoProperties.algorithmProperties.classicalSecurityLevel` | partial | Algorithm assets that have a number of bits under [Security levels](#security-levels). Omitted for every other one, including AES when the line does not name a key length. | [classicalSecurityLevel](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_cryptoProperties_algorithmProperties_classicalSecurityLevel) | 454 |
| `components[].cryptoProperties.algorithmProperties.nistQuantumSecurityLevel` | partial | Algorithm assets that have a category under [Security levels](#security-levels). The value 0, for classical public-key algorithms such as RSA, says that the algorithm meets none of the NIST categories. Omitted for every other one, including ML-KEM, ML-DSA and SLH-DSA when the line does not name a parameter set. | [nistQuantumSecurityLevel](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_cryptoProperties_algorithmProperties_nistQuantumSecurityLevel) | 455 |
| `components[].cryptoProperties.algorithmProperties.executionEnvironment` | not emitted | Declared and never assigned. See F8. | [executionEnvironment](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_cryptoProperties_algorithmProperties_executionEnvironment) | declared at 91 |
| `components[].cryptoProperties.algorithmProperties.implementationPlatform` | not emitted | Declared and never assigned. See F8. | [implementationPlatform](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_cryptoProperties_algorithmProperties_implementationPlatform) | declared at 92 |
| `components[].cryptoProperties.algorithmProperties.certificationLevel` | not emitted | Declared and never assigned. See F8. | [certificationLevel](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_cryptoProperties_algorithmProperties_certificationLevel) | declared at 93 |
| `components[].cryptoProperties.algorithmProperties.mode` | not emitted | Declared and never assigned. See F8. | [mode](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_cryptoProperties_algorithmProperties_mode) | declared at 94 |
| `components[].cryptoProperties.algorithmProperties.padding` | not emitted | Declared and never assigned. See F8. | [padding](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_cryptoProperties_algorithmProperties_padding) | declared at 95 |
| `components[].cryptoProperties.algorithmProperties.cryptoFunctions` | not emitted | Declared and never assigned. See F8. | [cryptoFunctions](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_cryptoProperties_algorithmProperties_cryptoFunctions) | declared at 96 |
| `components[].cryptoProperties.certificateProperties` | not emitted | Certificate findings are written with `assetType` `certificate` and no properties block. See F5. | [certificateProperties](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_cryptoProperties_certificateProperties) | declared at 73 and 103-109 |
| `components[].cryptoProperties.protocolProperties` | emitted | Protocol assets, that is TLS findings. | [protocolProperties](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_cryptoProperties_protocolProperties) | 471-480 |
| `components[].cryptoProperties.protocolProperties.type` | emitted | Protocol assets. Value `tls`; the TLS patterns also match SSL versions, which are written as `tls` too. | [protocolProperties.type](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_cryptoProperties_protocolProperties_type) | 473-475, 216-225 |
| `components[].cryptoProperties.protocolProperties.version` | partial | Protocol assets whose match names TLS 1.0, 1.1, 1.2 or 1.3, written as `TLSv1.2`, `TLS_1_3`, `TLS-1.2` or `TLS13`. A match that names an SSL version gets no version. See F4. | [protocolProperties.version](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_cryptoProperties_protocolProperties_version) | 476-479, 667-682 |
| `components[].cryptoProperties.protocolProperties.cipherSuites` | not emitted | Declared and never assigned. See F4. | [protocolProperties.cipherSuites](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_cryptoProperties_protocolProperties_cipherSuites) | declared at 114 |
| `components[].cryptoProperties.relatedCryptoMaterialProperties.type` | emitted | Key material, that is findings in the `Secret Detection` category such as a private key header. Values come from the CycloneDX enum, and anything unrecognized is written as `unknown`. | [relatedCryptoMaterialProperties.type](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_cryptoProperties_relatedCryptoMaterialProperties_type) | 436-441, 287-314 |
| `components[].cryptoProperties.relatedCryptoMaterialProperties.size` | not emitted | Copied from the finding's key size, which no key material pattern records. See F6. | [relatedCryptoMaterialProperties.size](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_cryptoProperties_relatedCryptoMaterialProperties_size) | 439 |
| `components[].cryptoProperties.relatedCryptoMaterialProperties.state` | not emitted | Declared and never assigned. See F8. | [relatedCryptoMaterialProperties.state](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_cryptoProperties_relatedCryptoMaterialProperties_state) | declared at 84 |
| `components[].cryptoProperties.oid` | partial | Algorithms whose name is in the OID table in `pkg/types/types.go`. Of the algorithm names the detection patterns report, only `RSA` is in that table today. See F6. | [oid](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_cryptoProperties_oid) | 428-431, 378-387 |
| `components[].evidence.occurrences[].location` | emitted | Every component, once per occurrence. The file path relative to the scan root. | [location](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_evidence_occurrences_items_location) | 420, 487 |
| `components[].evidence.occurrences[].line` | emitted | Every component, once per occurrence. | [line](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_evidence_occurrences_items_line) | 421, 488 |
| `components[].evidence.occurrences[].symbol` | emitted | Every component, once per occurrence. The matched text. | [symbol](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_evidence_occurrences_items_symbol) | 422, 489 |

## Security levels

`classicalSecurityLevel` and `nistQuantumSecurityLevel` hold only what a
standard says about the algorithm. CryptoScan does not estimate a level for a
family of algorithms, and does not work one out from the digits in a name. The JSON report has the same values, in `securityLevel` as
`classicalBits` and `nistQuantumLevel`. They are in `pkg/strength/table.go`,
and `pkg/strength/docs_test.go` checks that this page has the same ones.

| Algorithm | Classical bits | NIST category | Source |
|---|---|---|---|
| `ML-KEM-512` | none | 1 | FIPS 203, section 8 |
| `ML-KEM-768` | none | 3 | FIPS 203, section 8 |
| `ML-KEM-1024` | none | 5 | FIPS 203, section 8 |
| `ML-DSA-44` | none | 2 | FIPS 204, section 4, Table 1 |
| `ML-DSA-65` | none | 3 | FIPS 204, section 4, Table 1 |
| `ML-DSA-87` | none | 5 | FIPS 204, section 4, Table 1 |
| `SLH-DSA-SHA2-128s`, `SLH-DSA-SHA2-128f`, `SLH-DSA-SHAKE-128s`, `SLH-DSA-SHAKE-128f`, `SLH-DSA-128s`, `SLH-DSA-128f` | none | 1 | FIPS 205, section 11, Table 2 |
| `SLH-DSA-SHA2-192s`, `SLH-DSA-SHA2-192f`, `SLH-DSA-SHAKE-192s`, `SLH-DSA-SHAKE-192f`, `SLH-DSA-192s`, `SLH-DSA-192f` | none | 3 | FIPS 205, section 11, Table 2 |
| `SLH-DSA-SHA2-256s`, `SLH-DSA-SHA2-256f`, `SLH-DSA-SHAKE-256s`, `SLH-DSA-SHAKE-256f`, `SLH-DSA-256s`, `SLH-DSA-256f` | none | 5 | FIPS 205, section 11, Table 2 |
| `AES-128`, `AES-128-GCM`, `AES-128-ECB` | 128 | 1 | Bits: SP 800-57 Part 1 Rev. 5, section 5.6.1.1, Table 2. Category: SP 800-57 Part 1 Rev. 6 (initial public draft), section 4.6.1.1, Table 3 |
| `AES-192`, `AES-192-GCM`, `AES-192-ECB` | 192 | 3 | Bits: SP 800-57 Part 1 Rev. 5, section 5.6.1.1, Table 2. Category: SP 800-57 Part 1 Rev. 6 (initial public draft), section 4.6.1.1, Table 3 |
| `AES-256`, `AES-256-GCM`, `AES-256-ECB` | 256 | 5 | Bits: SP 800-57 Part 1 Rev. 5, section 5.6.1.1, Table 2. Category: SP 800-57 Part 1 Rev. 6 (initial public draft), section 4.6.1.1, Table 3 |
| `RSA-1024` | 80 | 0 | Bits: SP 800-57 Part 1 Rev. 5, section 5.6.1.1, Table 2. Category: SP 800-57 Part 1 Rev. 6 (initial public draft), section 4.6.1.2 |
| `RSA-2048` | 112 | 0 | Bits: SP 800-57 Part 1 Rev. 5, section 5.6.1.1, Table 2. Category: SP 800-57 Part 1 Rev. 6 (initial public draft), section 4.6.1.2 |
| `RSA`, `DSA`, `DH`, `ECC` | none | 0 | SP 800-57 Part 1 Rev. 6 (initial public draft), section 4.6.1.2 |

- FIPS 203, 204 and 205 give a category and no number of bits. They say that
  security strength "is not described by a single number, such as '128 bits of
  security.'"
- SP 800-57 Part 1 Rev. 5 (May 2020) was the latest final edition on
  2026-12-29, and it does not give the categories. The categories of AES and
  the 0 of the classical public-key algorithms come from the initial public
  draft of Rev. 6 (December 2025), and can change before it is final.
- A line inside a comment of several lines that has no comment marker of its
  own is read as code, so a parameter set it names still gives a level.
- For RSA with a 1024-bit key, SP 800-57 gives at most 80 bits.
- AES-GCM and AES-ECB have the values of AES, because a mode has the strength
  of its block cipher (SP 800-57 Part 1 Rev. 5, section 5.6.1.1). That says
  nothing about whether the mode is safe to use: ECB is reported as a finding
  at every key length.

These names carry no level:

| Algorithm | Why it has no level |
|---|---|
| `ML-KEM`, `ML-DSA`, `SLH-DSA`, `AES`, `AES-GCM`, `AES-ECB` | The level depends on the parameter set or key length, and the line does not name one, or names several. This includes Kyber, Dilithium and SPHINCS+, which are reported under the names of the standards. The standards differ from those submissions, so `Kyber1024` is not given the level of ML-KEM-1024, also when a comment beside it names ML-KEM-1024. |
| `LMS`, `XMSS` | SP 800-208 gives no category. The draft of SP 800-57 Part 1 Rev. 6 gives one for each hash length, and CryptoScan does not read the parameter set. |
| `FN-DSA`, `FN-DSA-512`, `FN-DSA-1024`, `DES`, `RC4`, `Blowfish`, `ChaCha20`, `ChaCha20-Poly1305`, `XChaCha20` | None of the standards above gives it a strength. |
| `3DES` | SP 800-57 Part 1 Rev. 5 gives at most 80 bits with two keys and 112 with three, and the name does not say which. |
| `MD5`, `SHA-1`, `SHA-2`, `SHA-3`, `SHAKE`, `BLAKE2`, `BLAKE3` | The strength of a hash function depends on what the application needs from it (SP 800-57 Part 1 Rev. 5, section 5.6.1.2). |
| `HMAC-MD5`, `HMAC-SHA1`, `HMAC-SHA2`, `HMAC-SHA3`, `KMAC`, `CMAC`, `GMAC`, `CBC-MAC`, `Poly1305`, `HKDF`, `PBKDF2`, `Argon2`, `scrypt`, `bcrypt` | The strength depends on the key or the secret it is given, which the source line does not show. |
| `Hybrid-KEM`, `Hybrid-TLS`, `Composite-Signature` | It combines two algorithms, and the strength depends on how (FIPS 203, section 3.3). |
| `TLS` | It is a protocol. |

A cryptographic library that provides several algorithms is reported under all
their names, and carries no level either.

## NTIA minimum elements

Source: *The Minimum Elements For a Software Bill of Materials (SBOM)*, United
States Department of Commerce, July 12, 2021
([PDF](https://www.ntia.gov/sites/default/files/publications/sbom_minimum_elements_report_0.pdf)).
The field names and descriptions below are quoted from its data fields table.
The report does not map its fields to CycloneDX paths; the mapping here is
ours.

These elements were written for software bills of materials. In a CBOM most
components are algorithms, keys or certificates rather than software packages,
so supplier and version say little about most rows. They do matter for a
cryptographic library that a project depends on.

| NTIA data field | NTIA description | JSON path | Status | Notes |
|---|---|---|---|---|
| Supplier Name | The name of an entity that creates, defines, and identifies components. | `components[].supplier` | not emitted | See F2. |
| Component Name | Designation assigned to a unit of software defined by the original supplier. | `components[].name` | emitted | The algorithm name, or the detection pattern's name for key material and certificates. |
| Version of the Component | Identifier used by the supplier to specify a change in software from a previously identified version. | `components[].version` | not emitted | Not meaningful for an algorithm, meaningful for a library dependency. See F2. |
| Other Unique Identifiers | Other identifiers that are used to identify a component, or serve as a look-up key for relevant databases. | `components[].cryptoProperties.oid` | partial | Only for algorithms in the OID table. `bom-ref` is unique within one CBOM only, so it is not counted here. See F6. |
| Dependency Relationship | Characterizing the relationship that an upstream component X is included in software Y. | `dependencies[]` | not emitted | See F3. |
| Author of SBOM Data | The name of the entity that creates the SBOM data for this component. | `metadata.tools[]` | partial | Names the tool and its vendor. The person or organization that ran the scan is not recorded. See F7. |
| Timestamp | Record of the date and time of the SBOM data assembly. | `metadata.timestamp` | emitted | |

## CISA and NIST CBOM minimum elements

As of 2026-10-16, CISA and NIST have not published minimum elements for a
CBOM, so this page makes no claim against them.

Secondary reporting says an executive order signed on 2026-06-22 directs CISA,
working with NIST, to publish them within 270 days, which would be about
2027-03-19. The order's number, section and exact deadline are NOT VERIFIED
here, because its primary text in the Federal Register has not been read.

When the list is published, this page is where CryptoScan tracks it. Each
published element gets a row in a new table, mapped to the paths above with
the same three statuses, and the same test checks those rows. Until then, the
NTIA table above is the closest published list this page could check against
its primary text.

## Follow-up work

Rows marked `not emitted` or `partial` point to one of these items. None of
them has a date. An item keeps its number when an earlier one is done.

- **F2. Supplier and version for cryptographic libraries.** The scanner reads
  library versions from dependency files, but the CBOM does not carry them, and
  no component names a supplier.
- **F3. Dependency relationships for hybrid constructions.** The reporter can
  link a hybrid to its classical and post-quantum parts only when the algorithm
  name carries both, for example `X25519` and `MLKEM`. The hybrid patterns
  report `Hybrid-KEM`, `Hybrid-TLS` and `Composite-Signature`, so no link is
  written.
- **F4. Cipher suites and SSL versions for TLS findings.** TLS findings are
  written as protocol assets with the TLS version their match names. They do
  not carry `cipherSuites`, and a match that names an SSL version, such as
  `SSLv3`, gets no version.
- **F5. Certificate properties for certificate findings.** Subject, issuer,
  validity dates and signature algorithm, where the certificate can be read.
- **F6. Sizes and identifiers that are not read.** RSA key sizes other than
  1024 and 2048 bits, the sizes of DSA and DH keys, elliptic curves, the
  parameter sets of LMS and XMSS, and the size of detected key material are not
  read from the source, so those components name no size. Most algorithms have
  no entry in the OID table. A scan keeps one finding for each category on a
  line, so a line that names two algorithms of one category gives a component
  for one of them, and a line that names two parameter sets of one algorithm
  gives a component with no level.
- **F7. Record who produced the CBOM.** Write `metadata.authors` or
  `metadata.manufacturer`, so the BOM names the organization that ran the scan
  and not only the tool.
- **F8. Declared fields that are never written.** `services`, the
  `algorithmProperties` fields `executionEnvironment`,
  `implementationPlatform`, `certificationLevel`, `mode`, `padding` and
  `cryptoFunctions`, and `relatedCryptoMaterialProperties.state` are declared
  in the reporter and never assigned. Each one is either filled from real
  evidence or removed from the reporter.
