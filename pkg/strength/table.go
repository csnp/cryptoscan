// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package strength

// The standards the values in levels come from, each with the place in it
// that states the value. docs/cbom-fields.md has the same table for readers of
// a report, and a test keeps the two in step.
const (
	// "ML-KEM-512 is claimed to be in security category 1, ML-KEM-768 is
	// claimed to be in security category 3, and ML-KEM-1024 is claimed to be
	// in security category 5."
	fips203 = "FIPS 203, section 8"

	// The row "Claimed security strength".
	fips204 = "FIPS 204, section 4, Table 1"

	// The column "security category". The sets with n = 16, the ones named
	// 128, are in category 1, those with n = 24 in category 3 and those with
	// n = 32 in category 5, for SHA2 and SHAKE alike.
	fips205 = "FIPS 205, section 11, Table 2"

	// "Comparable security strengths of symmetric block cipher and
	// asymmetric-key algorithms", with key lengths in columns.
	sp80057 = "SP 800-57 Part 1 Rev. 5, section 5.6.1.1, Table 2"

	// Rev. 5 does not give the categories. The draft of Rev. 6 (December
	// 2025) does: category 1 is as hard to break as a key search on AES-128,
	// category 3 on AES-192 and category 5 on AES-256.
	sp80057DraftAES = "SP 800-57 Part 1 Rev. 6 (initial public draft), section 4.6.1.1, Table 3"

	// The classical public-key algorithms "do not satisfy the requirements
	// for category 1 [...], since they can be broken with a quantum computer
	// with relatively few resources compared to those needed for a key search
	// on a 128-bit block cipher."
	sp80057DraftClassical = "SP 800-57 Part 1 Rev. 6 (initial public draft), section 4.6.1.2"
)

// levels holds the strength of every algorithm name a report can carry for
// which a standard gives one. A row is added only with the standard, and the
// place in it, that states each value.
var levels = withSLHDSA(map[string]Level{
	// The table of SP 800-57 has a row for these two RSA key sizes. It gives
	// "at most 80" bits for 1024.
	"RSA-1024": {ClassicalBits: 80, ClassicalBitsSource: sp80057, Category: 0, CategorySource: sp80057DraftClassical},
	"RSA-2048": {ClassicalBits: 112, ClassicalBitsSource: sp80057, Category: 0, CategorySource: sp80057DraftClassical},

	// With no key size there is no number of bits, but the category is the
	// same at every size.
	"RSA": {Category: 0, CategorySource: sp80057DraftClassical},
	"DSA": {Category: 0, CategorySource: sp80057DraftClassical},
	"DH":  {Category: 0, CategorySource: sp80057DraftClassical},
	"ECC": {Category: 0, CategorySource: sp80057DraftClassical},

	// A mode of operation has the strength of its block cipher (SP 800-57
	// Part 1 Rev. 5, section 5.6.1.1, item 2).
	"AES-128":     {ClassicalBits: 128, ClassicalBitsSource: sp80057, Category: 1, CategorySource: sp80057DraftAES},
	"AES-192":     {ClassicalBits: 192, ClassicalBitsSource: sp80057, Category: 3, CategorySource: sp80057DraftAES},
	"AES-256":     {ClassicalBits: 256, ClassicalBitsSource: sp80057, Category: 5, CategorySource: sp80057DraftAES},
	"AES-128-GCM": {ClassicalBits: 128, ClassicalBitsSource: sp80057, Category: 1, CategorySource: sp80057DraftAES},
	"AES-192-GCM": {ClassicalBits: 192, ClassicalBitsSource: sp80057, Category: 3, CategorySource: sp80057DraftAES},
	"AES-256-GCM": {ClassicalBits: 256, ClassicalBitsSource: sp80057, Category: 5, CategorySource: sp80057DraftAES},
	"AES-128-ECB": {ClassicalBits: 128, ClassicalBitsSource: sp80057, Category: 1, CategorySource: sp80057DraftAES},
	"AES-192-ECB": {ClassicalBits: 192, ClassicalBitsSource: sp80057, Category: 3, CategorySource: sp80057DraftAES},
	"AES-256-ECB": {ClassicalBits: 256, ClassicalBitsSource: sp80057, Category: 5, CategorySource: sp80057DraftAES},

	"ML-KEM-512":  {Category: 1, CategorySource: fips203},
	"ML-KEM-768":  {Category: 3, CategorySource: fips203},
	"ML-KEM-1024": {Category: 5, CategorySource: fips203},

	"ML-DSA-44": {Category: 2, CategorySource: fips204},
	"ML-DSA-65": {Category: 3, CategorySource: fips204},
	"ML-DSA-87": {Category: 5, CategorySource: fips204},
})

// withSLHDSA adds the twelve SLH-DSA parameter sets of FIPS 205, and the same
// names without the hash function, as in SLH-DSA-128f: the category does not
// depend on it.
func withSLHDSA(table map[string]Level) map[string]Level {
	for size, category := range map[string]int{"128": 1, "192": 3, "256": 5} {
		for _, hash := range []string{"SHA2-", "SHAKE-", ""} {
			for _, variant := range []string{"s", "f"} {
				table["SLH-DSA-"+hash+size+variant] = Level{Category: category, CategorySource: fips205}
			}
		}
	}
	return table
}

// Why a name is in noLevel.
const (
	noSize = "the strength depends on the parameter set or key length, and the name has none"

	notCovered = "none of the standards cited in this file gives it a strength"

	hashUse = "the strength of a hash function depends on what the application needs from it " +
		"(SP 800-57 Part 1 Rev. 5, section 5.6.1.2)"

	inputs = "the strength depends on the key or the secret it is given, which the source line does not show"

	combination = "it combines two algorithms, and the strength depends on how: a combined KEM that includes ML-KEM " +
		"might not keep the security ML-KEM has (FIPS 203, section 3.3)"
)

// noLevel lists every algorithm name a report can carry that is given no
// strength, with the reason. A name belongs here or in levels, and a test
// fails for one that is in neither.
var noLevel = map[string]string{
	"AES":     noSize,
	"AES-GCM": noSize,
	"AES-ECB": noSize,
	// FIPS 203, 204 and 205 give a category for each parameter set and none
	// for the family. Findings for Kyber, Dilithium and SPHINCS+ also carry
	// these names. The standards change those submissions, in two cases
	// because a set of the submission fell short of its category (FIPS 204,
	// appendix D.1; FIPS 205, appendix A), so their sets are not read as sets
	// of the standards.
	"ML-KEM":  noSize,
	"ML-DSA":  noSize,
	"SLH-DSA": noSize,

	"3DES": "SP 800-57 Part 1 Rev. 5 gives at most 80 bits with two keys and 112 with three, " +
		"and the name does not say which",

	// SP 800-208 states no category for either. Table 5 of the draft of
	// SP 800-57 Part 1 Rev. 6 puts the sets with a 192-bit hash in category 3
	// and those with a 256-bit hash in category 5, and no parameter set is
	// read from the source.
	"LMS":  noSize,
	"XMSS": noSize,

	"FN-DSA":      notCovered,
	"FN-DSA-512":  notCovered,
	"FN-DSA-1024": notCovered,

	"DES":               notCovered,
	"RC4":               notCovered,
	"Blowfish":          notCovered,
	"ChaCha20":          notCovered,
	"ChaCha20-Poly1305": notCovered,
	"XChaCha20":         notCovered,

	"MD5":    hashUse,
	"SHA-1":  hashUse,
	"SHA-2":  hashUse,
	"SHA-3":  hashUse,
	"SHAKE":  hashUse,
	"BLAKE2": hashUse,
	"BLAKE3": hashUse,

	"HMAC-MD5":  inputs,
	"HMAC-SHA1": inputs,
	"HMAC-SHA2": inputs,
	"HMAC-SHA3": inputs,
	"KMAC":      inputs,
	"CMAC":      inputs,
	"GMAC":      inputs,
	"CBC-MAC":   inputs,
	"Poly1305":  inputs,
	"HKDF":      inputs,
	"PBKDF2":    inputs,
	"Argon2":    inputs,
	"scrypt":    inputs,
	"bcrypt":    inputs,

	"Hybrid-KEM":          combination,
	"Hybrid-TLS":          combination,
	"Composite-Signature": combination,

	"TLS": "it is a protocol, whose strength is that of the algorithms it agrees on",
}
