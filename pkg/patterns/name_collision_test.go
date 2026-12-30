// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package patterns

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// raisedBy returns the IDs of the patterns that match line.
func raisedBy(m *Matcher, line string) []string {
	var ids []string
	for _, f := range m.Match(line, "app.py", 1) {
		ids = append(ids, f.PatternID)
	}
	return ids
}

// Three post-quantum algorithms share their name with software that has
// nothing to do with them, so the name alone must not report the algorithm:
//   - Falcon is a Python web framework, and npm and Go packages.
//   - Kyber is a Go library for elliptic-curve cryptography
//     (go.dedis.ch/kyber), and an exchange for crypto-currency tokens.
//   - LMS is short for learning management system.
func TestASharedNameAloneIsNotReported(t *testing.T) {
	lines := map[string][]string{
		"PQC-FNDSA-001": {
			`import falcon`,
			`import falcon.asgi`,
			`from falcon import App`,
			`from falcon import testing`,
			`app = falcon.API()`,
			`app = falcon.App(middleware=[AuthMiddleware()])`,
			`resp.status = falcon.HTTP_200`,
			`raise falcon.HTTPBadRequest(title="Missing key")`,
			`def verify_signature(req: falcon.Request, public_key) -> bool:`,
			`falcon==3.1`,
			`falcon>=3.1,<4`,
			`  "falcon": "^1.4.0",`,
			`const falcon = require('falcon');`,
			`import { Falcon } from 'falcon';`,
			`	"github.com/fiatjaf/falcon"`,
			`require github.com/fiatjaf/falcon v0.1.0`,
			`	falcon.Run()`,
			`image: registry.example/falcon-sensor:7.10`,
			`model = "falcon-40b-instruct"`,
			`class Falcon(Bird):`,
			`from falcon import Request, Response`,
			`from falcon import PublicKeyMiddleware`,
			`signature = falcon.Header("X-Signature")`,
			`def check(signature: falcon.Request) -> bool:`,
			`design: falcon`,
			`framework: falcon`,
		},
		"PQC-MLKEM-001": {
			`	"go.dedis.ch/kyber/v3"`,
			`	"go.dedis.ch/kyber/v3/group/edwards25519"`,
			`require go.dedis.ch/kyber/v3 v3.1.0`,
			`	secret kyber.Scalar`,
			`	public kyber.Point`,
			`func Sign(suite Suite, x kyber.Scalar, msg []byte) ([]byte, error) {`,
			`const kyber = new web3.eth.Contract(KyberNetworkProxy, address);`,
			`await kyber.methods.swapEtherToToken(token, rate).send({ from: account });`,
			`const sources = ['uniswap', 'kyber', 'sushiswap'];`,
			`from kyber import KyberNetworkProxy`,
			`exchange: kyber`,
			`kem := kyber.Scalar`,
			`kem = kyber.suite()`,
		},
		"PQC-LMS-001": {
			`from lms.djangoapps.courseware import views`,
			`import lms.envs.common as common`,
			`LMS = "Learning Management System"`,
			`lms = connect("https://school.example/lms/api")`,
			`return lms.enroll(student, course)`,
			`lms.verify(launch_token, platform_key)`,
			`const title = 'Moodle LMS';`,
			`lms:`,
			`assets/lms_h5/index.js`,
			`import lmsh5`,
			`design: LMS`,
			`signature = lms.sign_launch(token)`,
		},
	}
	m := NewMatcher()
	for id, list := range lines {
		for _, line := range list {
			if slices.Contains(raisedBy(m, line), id) {
				t.Errorf("%s matches %q, which does not name the algorithm", id, line)
			}
		}
	}
}

// The same algorithms are still reported from the names and calls that only
// their implementations use.
func TestSharedNameWithAlgorithmIsReported(t *testing.T) {
	lines := map[string][]string{
		"PQC-FNDSA-001": {
			`falcon512`,
			`Falcon-1024`,
			`FALCON_512`,
			`OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_falcon_512);`,
			`OQS_SIG_alg_falcon_padded_1024`,
			`from pqcrypto.sign.falcon_512 import generate_keypair, sign, verify`,
			`pqcrypto.sign.falcon_512`,
			`from pqcrypto.sign import falcon_1024`,
			`sig = oqs.Signature("Falcon-512")`,
			`sig = oqs.Signature("Falcon-padded-512")`,
			`openssl req -x509 -newkey falcon512 -keyout ca.pem`,
			`openssl req -x509 -newkey p256_falcon512 -keyout ca.pem`,
			`openssl genpkey -algorithm falconpadded1024`,
			`PQCLEAN_FALCON512_CLEAN_crypto_sign(pk, sk);`,
			`KeyPairGenerator kpg = KeyPairGenerator.getInstance("Falcon", "BCPQC");`,
			`Signature signer = Signature.getInstance("FALCON", "BCPQC");`,
			`kpg.initialize(FalconParameterSpec.falcon_512);`,
			`import org.bouncycastle.pqc.crypto.falcon.FalconKeyPairGenerator;`,
			`sk = falcon.SecretKey(512)`,
			`pk = falcon.PublicKey(sk)`,
			`sig = oqs.Signature("Falcon")`,
			`from pqcrypto.sign import falcon`,
			`import { falcon512padded } from '@noble/post-quantum/falcon.js';`,
			`const keys = falcon512padded.keygen(seed);`,
			`const ok = falcon1024padded.verify(sig, msg, keys.publicKey);`,
			`	"github.com/algorand/falcon"`,
			`from falcon import SecretKey, PublicKey`,
			`from falcon import falcon, PublicKey`,
			`#include <wolfssl/wolfcrypt/falcon.h>`,
			`import org.bouncycastle.pqc.jcajce.provider.falcon.BCFalconPublicKey;`,
			`sk = falcon.PrivateKey(512)`,
			`pk, sk, err := falcon.GenerateKey(seed)`,
			`var pair falcon.KeyPair`,
			`signature_algorithm: falcon`,
			`signature_algorithm: "falcon"  # signs the release`,
			`{"sigAlg": "falcon", "hash": "sha256"}`,
			`fn-dsa`,
			`FN-DSA-512`,
			`use fn_dsa::{sign_key_size, vrfy_key_size};`,
			`FNDSA`,
		},
		"PQC-MLKEM-001": {
			`ML-KEM-768`,
			`mlkem768`,
			`Kyber768`,
			`kyber_1024`,
			`Kyber-512`,
			`kem = oqs.KeyEncapsulation("Kyber768")`,
			`const kyber = require('crystals-kyber');`,
			`let keys = kyber.KeyGen768();`,
			`k := kyber.NewKyber768()`,
			`pk, sk = kyber.keygen()`,
			`let (ct, ss) = kyber::encapsulate(&pk, &mut rng)?;`,
			`ss = kyber.decaps(sk, ct)`,
			`KeyPairGenerator kpg = KeyPairGenerator.getInstance("KYBER", "BCPQC");`,
			`import org.bouncycastle.pqc.crypto.crystals.kyber.KyberParameters;`,
			`from pqcrypto.kem import kyber`,
			`liboqs built with kyber`,
			`pk, sk = kyber.keypair()`,
			`pk, sk = kyber.generate_keypair()`,
			`	"github.com/symbolicsoft/kyber-k2so"`,
			`from kyber import Kyber`,
			`#include <wolfssl/wolfcrypt/kyber.h>`,
			`#include <wolfssl/wolfcrypt/ext_kyber.h>`,
			`import org.bouncycastle.pqc.jcajce.provider.kyber.BCKyberPublicKey;`,
			`kem: kyber`,
			`kem = "kyber"`,
			`kem_algorithm: kyber,`,
			`./configure --enable-kyber`,
		},
		"PQC-LMS-001": {
			`LMS_SHA256_M32_H10`,
			`LMS_SHAKE_M24_H5`,
			`sig = oqs.StatefulSignature("LMS_SHA256_H10_W8")`,
			`OQS_SIG_STFL_alg_lms_sha256_h5_w1`,
			`LMS-SHA256-H10`,
			`LMS-H15`,
			`LMS-H5`,
			`LMS_SHA256`,
			`LMS-SHA256`,
			`LMS-HSS`,
			`LMS/HSS`,
			`#include <wolfssl/wolfcrypt/lms.h>`,
			`firmware_signature: LMS`,
			`signature = lms_sign(message, private_key)`,
			`lms_keypair = generate_lms_keypair()`,
			`HSS/LMS`,
			`hss_lms`,
			`from hsslms import LMS_Priv`,
			`Leighton-Micali signatures`,
			`KeyPairGenerator kpg = KeyPairGenerator.getInstance("LMS", "BCPQC");`,
			`import org.bouncycastle.pqc.crypto.lms.LMSigParameters;`,
		},
	}
	m := NewMatcher()
	for id, list := range lines {
		for _, line := range list {
			if !slices.Contains(raisedBy(m, line), id) {
				t.Errorf("%s does not match %q", id, line)
			}
		}
	}
}

// A sized name is reported whole, with the prefix and suffix a library adds
// to it, so the finding shows the identifier a reader can search for.
func TestASizedFalconNameIsMatchedWhole(t *testing.T) {
	m := NewMatcher()
	for line, want := range map[string]string{
		`OQS_SIG_new(OQS_SIG_alg_falcon_512);`: `OQS_SIG_alg_falcon_512`,
		`PQCLEAN_FALCON512_CLEAN_crypto_sign(`: `PQCLEAN_FALCON512_CLEAN_crypto_sign`,
		`scheme = "Falcon-1024"`:               `Falcon-1024`,
	} {
		var got []string
		for _, f := range m.Match(line, "sign.c", 1) {
			if f.PatternID == "PQC-FNDSA-001" {
				got = append(got, f.Match)
			}
		}
		if len(got) != 1 || got[0] != want {
			t.Errorf("%q is matched as %q, want one match %q", line, got, want)
		}
	}
}

// The post-quantum table in PATTERNS.md gives examples of what each pattern
// detects, and a scan reports each of them. The LMS row gave LMS, which is not
// reported on its own because the name is shared, and HSS, which never was.
func TestPatternsPageExamplesAreReported(t *testing.T) {
	page, err := os.ReadFile("../../PATTERNS.md")
	if err != nil {
		t.Fatal(err)
	}
	codeSpan := regexp.MustCompile("`([^`]+)`")
	m := NewMatcher()
	examples := map[string]int{}
	for _, line := range strings.Split(string(page), "\n") {
		if !strings.HasPrefix(line, "| PQC-") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "| "), " | ")
		id, detects := cells[0], cells[len(cells)-1]
		for _, example := range codeSpan.FindAllStringSubmatch(detects, -1) {
			examples[id]++
			if !slices.Contains(raisedBy(m, example[1]), id) {
				t.Errorf("PATTERNS.md gives %s as an example for %s, which does not report it", example[1], id)
			}
		}
	}
	for _, id := range []string{"PQC-MLKEM-001", "PQC-FNDSA-001", "PQC-LMS-001"} {
		if examples[id] == 0 {
			t.Errorf("PATTERNS.md has no row with an example for %s", id)
		}
	}
}
