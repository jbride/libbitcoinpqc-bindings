package bitcoinpqc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

type fixture struct {
	SecretHex   string `json:"secret_hex"`
	EntropyHex  string `json:"entropy_hex"`
	ExpectedPK  string `json:"expected_pk_hex"`
	ExpectedSig string `json:"expected_sig_hex"`
	MessageHex  string `json:"message_hex"`
	Message     string `json:"message"`
}

func TestSizes(t *testing.T) {
	cases := []struct {
		alg    Algorithm
		pk, sk int
		sig    int
	}{
		{SECP256K1_SCHNORR, 32, 32, 64},
		{ML_DSA_44, 1312, 2560, 2420},
		{SLH_DSA_SHA2_128S, 32, 64, 7856},
	}
	if SECP256K1_SCHNORR != 0 || ML_DSA_44 != 1 || SLH_DSA_SHA2_128S != 2 {
		t.Fatal("algorithm wire values drifted from the C enum")
	}
	for _, tc := range cases {
		if got := PublicKeySize(tc.alg); got != tc.pk {
			t.Fatalf("%d public key size %d, want %d", tc.alg, got, tc.pk)
		}
		if got := SecretKeySize(tc.alg); got != tc.sk {
			t.Fatalf("%d secret key size %d, want %d", tc.alg, got, tc.sk)
		}
		if got := SignatureSize(tc.alg); got != tc.sig {
			t.Fatalf("%d signature size %d, want %d", tc.alg, got, tc.sig)
		}
	}
}

func TestSchnorrKnownAnswer(t *testing.T) {
	var v fixture
	loadFixture(t, "secp256k1_bip340_row0.json", &v)
	checkKnownAnswer(t, SECP256K1_SCHNORR, mustHex(t, v.SecretHex), mustHex(t, v.MessageHex), mustHex(t, v.ExpectedPK), mustHex(t, v.ExpectedSig), 32, 64)
}

func TestMLDSA44KnownAnswer(t *testing.T) {
	var v fixture
	loadFixture(t, "ml_dsa_44_golden.json", &v)
	checkKnownAnswer(t, ML_DSA_44, mustHex(t, v.EntropyHex), []byte(v.Message), mustHex(t, v.ExpectedPK), mustHex(t, v.ExpectedSig), 1312, 2420)
}

func TestSLHDSAKnownAnswer(t *testing.T) {
	var v fixture
	loadFixture(t, "slh_dsa_sha2_golden_vectors.json", &v)
	checkKnownAnswer(t, SLH_DSA_SHA2_128S, mustHex(t, v.EntropyHex), []byte(v.Message), mustHex(t, v.ExpectedPK), mustHex(t, v.ExpectedSig), 32, 7856)
}

func checkKnownAnswer(t *testing.T, alg Algorithm, entropy, message, wantPK, wantSig []byte, pkSize, sigSize int) {
	t.Helper()

	kp, err := GenerateKeyPair(alg, entropy)
	if err != nil {
		t.Fatal(err)
	}
	if len(kp.PublicKey.Bytes) != pkSize {
		t.Fatalf("public key length %d, want %d", len(kp.PublicKey.Bytes), pkSize)
	}
	sameBytes(t, "public key", kp.PublicKey.Bytes, wantPK)

	sig, err := Sign(kp.SecretKey, message)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig.Bytes) != sigSize {
		t.Fatalf("signature length %d, want %d", len(sig.Bytes), sigSize)
	}
	sameBytes(t, "signature", sig.Bytes, wantSig)

	if err := Verify(kp.PublicKey, message, Signature{Algorithm: alg, Bytes: wantSig}); err != nil {
		t.Fatalf("verify committed signature: %v", err)
	}

	flipped := bytes.Clone(wantSig)
	flipped[0] ^= 0x01
	if err := Verify(kp.PublicKey, message, Signature{Algorithm: alg, Bytes: flipped}); err == nil {
		t.Fatal("verify accepted a signature with one flipped bit")
	}

	other := ML_DSA_44
	if alg == ML_DSA_44 {
		other = SECP256K1_SCHNORR
	}
	if err := Verify(kp.PublicKey, message, Signature{Algorithm: other, Bytes: wantSig}); err == nil {
		t.Fatal("verify accepted a signature tagged with a different algorithm")
	}

	if err := Verify(kp.PublicKey, message, Signature{Algorithm: alg, Bytes: wantSig[:len(wantSig)-1]}); err == nil {
		t.Fatal("verify accepted a short signature")
	}
}

func loadFixture(t *testing.T, name string, dest any) {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source")
	}
	path := filepath.Join(filepath.Dir(file), "..", "..", "tests", "vectors", "fixtures", name)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, dest); err != nil {
		t.Fatal(err)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	return b
}

func sameBytes(t *testing.T, what string, got, want []byte) {
	t.Helper()
	if bytes.Equal(got, want) {
		return
	}
	gn, wn := 8, 8
	if len(got) < gn {
		gn = len(got)
	}
	if len(want) < wn {
		wn = len(want)
	}
	t.Fatalf("%s mismatch: len %d vs %d, got %x, want %x", what, len(got), len(want), got[:gn], want[:wn])
}
