// Package bitcoinpqc binds the libbitcoinpqc C library.
//
// The caller supplies key-generation entropy. This package does not read an
// operating-system random source. Signing takes no extra randomness: the
// signature is fixed by the secret key and the message.
//
// SECP256K1_SCHNORR signs a 32-byte BIP 340 message hash. The first 32 bytes
// are the signed message. ML_DSA_44 and SLH_DSA_SHA2_128S sign the raw message.
package bitcoinpqc

/*
#cgo CFLAGS: -I${SRCDIR}/../../libbitcoinpqc/include
#cgo LDFLAGS: ${SRCDIR}/../../build/lib/libbitcoinpqc.a ${SRCDIR}/../../build/lib/libsecp256k1.a
#include <libbitcoinpqc/bitcoinpqc.h>
*/
import "C"
import (
	"fmt"
	"unsafe"
)

// Algorithm is the C enum bitcoin_pqc_algorithm_t.
type Algorithm int

const (
	SECP256K1_SCHNORR Algorithm = 0
	ML_DSA_44         Algorithm = 1
	SLH_DSA_SHA2_128S Algorithm = 2
)

const (
	// ErrBadArgument is BITCOIN_PQC_ERROR_BAD_ARG.
	ErrBadArgument = -1
	// ErrBadKey is BITCOIN_PQC_ERROR_BAD_KEY.
	ErrBadKey = -2
	// ErrBadSignature is BITCOIN_PQC_ERROR_BAD_SIGNATURE.
	ErrBadSignature = -3
	// ErrNotImplemented is BITCOIN_PQC_ERROR_NOT_IMPLEMENTED.
	ErrNotImplemented = -4
	// ErrAlgorithmMismatch means the public key and the signature are for
	// different algorithms. The C verify function is not called.
	ErrAlgorithmMismatch = -5
)

// Error is a failed keygen, sign, or verify call.
type Error struct {
	Code int
}

func (e *Error) Error() string {
	switch e.Code {
	case ErrBadArgument:
		return "invalid arguments"
	case ErrBadKey:
		return "invalid key"
	case ErrBadSignature:
		return "invalid signature"
	case ErrNotImplemented:
		return "algorithm not implemented"
	case ErrAlgorithmMismatch:
		return "public key and signature algorithms differ"
	default:
		return fmt.Sprintf("libbitcoinpqc error %d", e.Code)
	}
}

// PublicKey is a public key for one algorithm.
type PublicKey struct {
	Algorithm Algorithm
	Bytes     []byte
}

// SecretKey is a secret key for one algorithm.
type SecretKey struct {
	Algorithm Algorithm
	Bytes     []byte
}

// Signature is a signature for one algorithm.
type Signature struct {
	Algorithm Algorithm
	Bytes     []byte
}

// KeyPair holds the public and secret key from one keygen call.
type KeyPair struct {
	PublicKey PublicKey
	SecretKey SecretKey
}

// PublicKeySize returns the public key size in bytes, or 0 for an unknown algorithm.
func PublicKeySize(algorithm Algorithm) int {
	return int(C.bitcoin_pqc_public_key_size(C.bitcoin_pqc_algorithm_t(algorithm)))
}

// SecretKeySize returns the secret key size in bytes, or 0 for an unknown algorithm.
func SecretKeySize(algorithm Algorithm) int {
	return int(C.bitcoin_pqc_secret_key_size(C.bitcoin_pqc_algorithm_t(algorithm)))
}

// SignatureSize returns the signature size in bytes, or 0 for an unknown algorithm.
func SignatureSize(algorithm Algorithm) int {
	return int(C.bitcoin_pqc_signature_size(C.bitcoin_pqc_algorithm_t(algorithm)))
}

// GenerateKeyPair derives a key pair from randomData.
//
// SECP256K1_SCHNORR uses the first 32 bytes as the secret scalar.
// ML_DSA_44 and SLH_DSA_SHA2_128S require at least 128 bytes.
func GenerateKeyPair(algorithm Algorithm, randomData []byte) (KeyPair, error) {
	if n := minEntropy(algorithm); n > 0 && len(randomData) < n {
		return KeyPair{}, &Error{Code: ErrBadArgument}
	}

	data, dataLen := cBytes(randomData)
	var kp C.bitcoin_pqc_keypair_t
	rc := C.bitcoin_pqc_keygen(C.bitcoin_pqc_algorithm_t(algorithm), &kp, data, dataLen)
	if rc != C.BITCOIN_PQC_OK {
		C.bitcoin_pqc_keypair_free(&kp)
		return KeyPair{}, fromC(rc)
	}
	defer C.bitcoin_pqc_keypair_free(&kp)

	return KeyPair{
		PublicKey: PublicKey{
			Algorithm: algorithm,
			Bytes:     C.GoBytes(kp.public_key, C.int(kp.public_key_size)),
		},
		SecretKey: SecretKey{
			Algorithm: algorithm,
			Bytes:     C.GoBytes(kp.secret_key, C.int(kp.secret_key_size)),
		},
	}, nil
}

// Sign signs message with secretKey.
//
// For SECP256K1_SCHNORR, message must be at least 32 bytes. Those first 32
// bytes are the BIP 340 message hash, not the raw message.
func Sign(secretKey SecretKey, message []byte) (Signature, error) {
	if secretKey.Algorithm == SECP256K1_SCHNORR && len(message) < 32 {
		return Signature{}, &Error{Code: ErrBadArgument}
	}

	sk, skLen := cBytes(secretKey.Bytes)
	msg, msgLen := cBytes(message)
	var sig C.bitcoin_pqc_signature_t
	rc := C.bitcoin_pqc_sign(
		C.bitcoin_pqc_algorithm_t(secretKey.Algorithm),
		sk,
		skLen,
		msg,
		msgLen,
		&sig,
	)
	if rc != C.BITCOIN_PQC_OK {
		C.bitcoin_pqc_signature_free(&sig)
		return Signature{}, fromC(rc)
	}
	defer C.bitcoin_pqc_signature_free(&sig)

	return Signature{
		Algorithm: secretKey.Algorithm,
		Bytes:     C.GoBytes(unsafe.Pointer(sig.signature), C.int(sig.signature_size)),
	}, nil
}

// Verify checks signature over message with publicKey.
//
// A signature whose algorithm differs from publicKey is refused here.
// A buffer shorter than SignatureSize is refused by the C library.
func Verify(publicKey PublicKey, message []byte, signature Signature) error {
	if publicKey.Algorithm != signature.Algorithm {
		return &Error{Code: ErrAlgorithmMismatch}
	}
	if publicKey.Algorithm == SECP256K1_SCHNORR && len(message) < 32 {
		return &Error{Code: ErrBadArgument}
	}

	pk, pkLen := cBytes(publicKey.Bytes)
	msg, msgLen := cBytes(message)
	sig, sigLen := cBytes(signature.Bytes)
	rc := C.bitcoin_pqc_verify(
		C.bitcoin_pqc_algorithm_t(publicKey.Algorithm),
		pk,
		pkLen,
		msg,
		msgLen,
		sig,
		sigLen,
	)
	return fromC(rc)
}

func minEntropy(algorithm Algorithm) int {
	switch algorithm {
	case SECP256K1_SCHNORR:
		return 32
	case ML_DSA_44, SLH_DSA_SHA2_128S:
		return 128
	default:
		return 0
	}
}

func cBytes(b []byte) (*C.uint8_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

func fromC(rc C.bitcoin_pqc_error_t) error {
	if rc == C.BITCOIN_PQC_OK {
		return nil
	}
	return &Error{Code: int(rc)}
}
