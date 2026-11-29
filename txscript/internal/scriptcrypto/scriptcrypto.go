// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

// Package scriptcrypto is the cryptographic boundary of the txscript spend
// path.  It exposes, as functions over byte slices only, every signature and
// curve primitive the script engine needs, and the hashes used by the hash
// opcodes, witness program and taproot commitment checks: the engine never
// sees curve points, scalars, big integers or parsed signature objects.
// (Sighash and sighash-midstate serialization in sighash.go and hashcache.go
// still hash through chainhash and crypto/sha256 directly.)
//
// The functions are thin wrappers over crypto/sha1, crypto/sha256,
// golang.org/x/crypto/ripemd160, chainhash and btcec/v2 (and through it
// github.com/decred/dcrd/dcrec/secp256k1/v4).  Their doc comments are the
// trusted specifications a verification of the engine relies on; each one
// states its inputs, the lengths it accepts and its exact accept/reject
// conditions.  Where the wrapped library is laxer than the relevant BIP
// (Schnorr s >= n, TapTweak t >= n), the check is made here explicitly, so the
// contracts follow BIP 340/341.  Changing the behaviour of any function here
// is a consensus change.
//
// Notation: int(b) is the unsigned big-endian integer encoded by b; p is the
// secp256k1 field prime 2^256 - 2^32 - 977; n is the secp256k1 group order
// 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141; G is the
// secp256k1 generator.
package scriptcrypto

import (
	"crypto/sha1"
	"crypto/sha256"
	"errors"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chainhash/v2"
	secpschnorr "github.com/decred/dcrd/dcrec/secp256k1/v4/schnorr"
	"golang.org/x/crypto/ripemd160"
)

// groupOrder is n, the order of the secp256k1 group, as 32 big-endian bytes.
var groupOrder = [32]byte{
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
	0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b,
	0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
}

// ScalarBelowOrder reports whether b, a 32-byte big-endian integer, is
// strictly less than the secp256k1 group order n.  It returns false for any
// length other than 32.  This is the range check BIP 340 applies to a
// signature's s and BIP 341 applies to the TapTweak hash t.
func ScalarBelowOrder(b []byte) bool {
	if len(b) != len(groupOrder) {
		return false
	}
	for i := range groupOrder {
		if b[i] != groupOrder[i] {
			return b[i] < groupOrder[i]
		}
	}
	return false
}

// errSchnorrSTooBig is the error btcec/v2 (v2.5.1 and later)
// schnorr.ParseSignature returns for s >= n.  It is constructed here as well so
// the rejection does not depend on which btcec version is linked.
var errSchnorrSTooBig = secpschnorr.Error{
	Err:         secpschnorr.ErrSigSTooBig,
	Description: "invalid signature: s >= group order",
}

// Sha256 returns SHA-256(data) (FIPS 180-4).  Any length, including empty.
func Sha256(data []byte) [32]byte {
	return sha256.Sum256(data)
}

// Sha1 returns SHA-1(data) (FIPS 180-4).  Any length, including empty.
func Sha1(data []byte) [20]byte {
	return sha1.Sum(data)
}

// Ripemd160 returns RIPEMD-160(data).  Any length, including empty.
func Ripemd160(data []byte) [20]byte {
	h := ripemd160.New()
	h.Write(data)
	var out [20]byte
	h.Sum(out[:0])
	return out
}

// Hash160 returns RIPEMD-160(SHA-256(data)).  Any length, including empty.
func Hash160(data []byte) [20]byte {
	h := sha256.Sum256(data)
	return Ripemd160(h[:])
}

// Hash256 returns SHA-256(SHA-256(data)).  Any length, including empty.
func Hash256(data []byte) [32]byte {
	return chainhash.DoubleHashH(data)
}

// TaggedHash returns the BIP 340 tagged hash
// SHA-256(SHA-256(tag) || SHA-256(tag) || msg).  tag and msg may have any
// length.
func TaggedHash(tag, msg []byte) [32]byte {
	return *chainhash.TaggedHash(tag, msg)
}

// ECDSAPubKeyParses reports whether pubKey is a valid secp256k1 public key in
// one of the SEC 1 encodings btcec.ParsePubKey accepts.  It returns true
// exactly when one of the following holds:
//
//   - len(pubKey) == 33, pubKey[0] is 0x02 or 0x03, x = int(pubKey[1:33])
//     < p, and x^3 + 7 is a square mod p (a curve point with that x exists;
//     the prefix selects the y parity, so it always exists then);
//   - len(pubKey) == 65, pubKey[0] is 0x04, 0x06 or 0x07, x = int(pubKey[1:33])
//     < p, y = int(pubKey[33:65]) < p, (x, y) is on the curve
//     (y^2 = x^3 + 7 mod p), and for 0x06 y is even, for 0x07 y is odd
//     ("hybrid" encodings).
//
// Every other input, including all other lengths and prefixes, is rejected.
func ECDSAPubKeyParses(pubKey []byte) bool {
	_, err := btcec.ParsePubKey(pubKey)
	return err == nil
}

// ECDSASignatureParsesBER reports whether sig is accepted by the lax ("BER")
// ECDSA signature parser, btcec/v2/ecdsa.ParseSignature, as used when neither
// ScriptVerifyDERSignatures nor ScriptVerifyStrictEncoding is set.  sig is the
// signature without the trailing sighash type byte.  Writing L = len(sig) and
// all lengths as unsigned bytes, it returns true exactly when all of:
//
//  1. L >= 8 (no upper bound on L);
//  2. sig[0] == 0x30;
//  3. with sl = sig[1], the byte sum sl+2 computed modulo 256 (so sl = 254
//     and 255 wrap to 0 and 1) is in [8, L]; only the first sl+2 bytes, T,
//     are examined from here on and any further bytes of sig are ignored;
//  4. T[2] == 0x02 and rLen = T[3] satisfies 1 <= rLen <= len(T)-7;
//  5. R = T[4:4+rLen] with leading zero bytes removed is at most 32 bytes
//     and 1 <= int(R) <= n-1;
//  6. T[4+rLen] == 0x02 and sLen = T[5+rLen] satisfies
//     1 <= sLen <= len(T)-(6+rLen);
//  7. S = T[6+rLen:6+rLen+sLen] with leading zero bytes removed is at most
//     32 bytes and 1 <= int(S) <= n-1;
//  8. 6+rLen+sLen == len(T).
//
// No sign bits or padding are checked.
func ECDSASignatureParsesBER(sig []byte) bool {
	_, err := ecdsa.ParseSignature(sig)
	return err == nil
}

// ECDSASignatureParsesDER reports whether sig is accepted by the strict
// ("DER") ECDSA signature parser, btcec/v2/ecdsa.ParseDERSignature, as used
// when ScriptVerifyDERSignatures or ScriptVerifyStrictEncoding is set.  sig is
// the signature without the trailing sighash type byte.  It returns true
// exactly when sig satisfies every condition of ECDSASignatureParsesBER and in
// addition:
//
//   - len(sig) <= 72;
//   - the R and S integer encodings (before leading zeros are removed) are
//     canonical: the first byte does not have its top bit (0x80) set, and if
//     the encoding is longer than one byte and its first byte is 0x00 then the
//     second byte has its top bit set.
//
// (Trailing bytes after the sl+2 bytes are still ignored by this parser; the
// engine's own checkSignatureEncoding rejects them first when the strict
// flags are set.)
func ECDSASignatureParsesDER(sig []byte) bool {
	_, err := ecdsa.ParseDERSignature(sig)
	return err == nil
}

// ecdsaVerify parses with the selected parser and verifies.
func ecdsaVerify(pubKey, sig, hash []byte, der bool) bool {
	key, err := btcec.ParsePubKey(pubKey)
	if err != nil {
		return false
	}
	var signature *ecdsa.Signature
	if der {
		signature, err = ecdsa.ParseDERSignature(sig)
	} else {
		signature, err = ecdsa.ParseSignature(sig)
	}
	if err != nil {
		return false
	}
	return signature.Verify(hash, key)
}

// ECDSAVerifyBER reports whether sig (without sighash type byte) is a valid
// ECDSA signature of the 32-byte digest hash under pubKey.  It returns true
// exactly when ECDSAPubKeyParses(pubKey) and ECDSASignatureParsesBER(sig) hold
// and, with Q the public key point, (r, s) the parsed integers and
// e = int(hash) mod n, the point X = (e*s^-1 mod n)*G + (r*s^-1 mod n)*Q is
// not the point at infinity and X.x mod n == r.  Both low and high S values
// are accepted (low S is enforced by the engine, not here).
func ECDSAVerifyBER(pubKey, sig, hash []byte) bool {
	return ecdsaVerify(pubKey, sig, hash, false)
}

// ECDSAVerifyDER is ECDSAVerifyBER with ECDSASignatureParsesDER in place of
// ECDSASignatureParsesBER.  On any sig both parsers accept it returns the same
// result as ECDSAVerifyBER, because both parsers yield the same (r, s).
func ECDSAVerifyDER(pubKey, sig, hash []byte) bool {
	return ecdsaVerify(pubKey, sig, hash, true)
}

// SchnorrPubKeyParse checks that pubKey is a BIP 340 x-only public key and
// returns the exact error btcec/v2/schnorr.ParsePubKey reports otherwise (the
// engine propagates this error value unchanged).  It returns nil exactly when
// len(pubKey) == 32, x = int(pubKey) < p and x^3 + 7 is a square mod p
// (lift_x succeeds).  A nil slice yields an error distinct from a non-nil
// empty slice.
func SchnorrPubKeyParse(pubKey []byte) error {
	_, err := schnorr.ParsePubKey(pubKey)
	return err
}

// SchnorrSignatureParse checks a 64-byte BIP 340 signature encoding.  It
// returns nil exactly when len(sig) == 64, int(sig[0:32]) < p and
// int(sig[32:64]) < n; as in BIP 340, a signature with s >= n is rejected.
// Otherwise it returns the error btcec/v2/schnorr.ParseSignature reports for
// the first failed condition, in that order (wrong length, then r >= p, then
// s >= n with kind secp256k1/v4/schnorr.ErrSigSTooBig).  The s range check is
// made here explicitly, independently of the linked btcec version.
func SchnorrSignatureParse(sig []byte) error {
	if _, err := schnorr.ParseSignature(sig); err != nil {
		return err
	}
	if !ScalarBelowOrder(sig[32:64]) {
		return errSchnorrSTooBig
	}
	return nil
}

// SchnorrVerify reports whether sig is a valid BIP 340 signature of the
// message hash under the x-only public key pubKey.  It returns true exactly
// when SchnorrPubKeyParse(pubKey) == nil, SchnorrSignatureParse(sig) == nil,
// len(hash) == 32 and, with P = lift_x(int(pubKey)), r = int(sig[0:32]),
// s = int(sig[32:64]) (which is < n) and e = int(TaggedHash("BIP0340/challenge", sig[0:32] || pubKey || hash))
// mod n, the point R = s*G - e*P is not infinity, has even y, and R.x == r.
func SchnorrVerify(pubKey, sig, hash []byte) bool {
	key, err := schnorr.ParsePubKey(pubKey)
	if err != nil {
		return false
	}
	if SchnorrSignatureParse(sig) != nil {
		return false
	}
	signature, err := schnorr.ParseSignature(sig)
	if err != nil {
		return false
	}
	return signature.Verify(hash, key)
}

// ErrTapTweakOutOfRange is returned by TaprootOutputKey when the TapTweak
// hash, read as a 256-bit big-endian integer, is not below the group order n.
// BIP 341: "If t >= order of secp256k1, fail."
var ErrTapTweakOutOfRange = errors.New("taproot tweak is not below the " +
	"secp256k1 group order")

// ErrTapTweakInfinity is returned by TaprootOutputKey when the tweaked point
// Q = P + t*G is the point at infinity.  BIP 341 (taproot_tweak_pubkey) and
// Bitcoin Core (secp256k1_xonly_pubkey_tweak_add_check) fail in that case.
var ErrTapTweakInfinity = errors.New("taproot tweaked output key is the " +
	"point at infinity")

// TapTweakHash returns TaggedHash("TapTweak", internalKey || merkleRoot).
func TapTweakHash(internalKey, merkleRoot []byte) [32]byte {
	msg := make([]byte, 0, len(internalKey)+len(merkleRoot))
	msg = append(msg, internalKey...)
	msg = append(msg, merkleRoot...)
	return TaggedHash(chainhash.TagTapTweak, msg)
}

// TaprootOutputKey computes the BIP 341 taproot output key for an x-only
// internal key and a script tree root (merkleRoot may have any length; the
// engine passes the 32-byte root, or an empty slice for no script tree).
//
// If SchnorrPubKeyParse(internalKey) != nil it returns that error and zero
// values.  Otherwise, with P = lift_x(int(internalKey)) and
// h = TapTweakHash(internalKey, merkleRoot): if int(h) >= n it returns
// ErrTapTweakOutOfRange (BIP 341: fail); otherwise, with t = int(h), it
// computes Q = P + t*G; if Q is the point at infinity it returns
// ErrTapTweakInfinity (BIP 341: fail); otherwise it returns Q's x coordinate
// as 32 big-endian bytes and whether Q's y coordinate is odd.
func TaprootOutputKey(internalKey, merkleRoot []byte) (
	outputKey [32]byte, yIsOdd bool, err error) {

	if _, err := schnorr.ParsePubKey(internalKey); err != nil {
		return outputKey, false, err
	}
	return taprootOutputKeyFromTweak(
		internalKey, TapTweakHash(internalKey, merkleRoot),
	)
}

// taprootOutputKeyFromTweak is TaprootOutputKey for a given tweak hash; the
// range check on the tweak (ErrTapTweakOutOfRange if int(tapTweakHash) >= n)
// and the point-at-infinity check on Q = P + t*G (ErrTapTweakInfinity) are
// made here, so both can be tested on chosen 32-byte values.  internalKey must
// satisfy SchnorrPubKeyParse.
func taprootOutputKeyFromTweak(internalKey []byte, tapTweakHash [32]byte) (
	outputKey [32]byte, yIsOdd bool, err error) {

	if !ScalarBelowOrder(tapTweakHash[:]) {
		return outputKey, false, ErrTapTweakOutOfRange
	}

	key, err := schnorr.ParsePubKey(internalKey)
	if err != nil {
		return outputKey, false, err
	}

	// This is the computation of txscript.ComputeTaprootOutputKey, on the
	// already x-only internal key, for a tweak known to be below n.
	var tweakScalar btcec.ModNScalar
	tweakScalar.SetBytes(&tapTweakHash)

	var internalPoint btcec.JacobianPoint
	key.AsJacobian(&internalPoint)

	var tPoint, taprootKey btcec.JacobianPoint
	btcec.ScalarBaseMultNonConst(&tweakScalar, &tPoint)
	btcec.AddNonConst(&internalPoint, &tPoint, &taprootKey)
	if (taprootKey.X.IsZero() && taprootKey.Y.IsZero()) ||
		taprootKey.Z.IsZero() {

		return outputKey, false, ErrTapTweakInfinity
	}
	taprootKey.ToAffine()

	q := btcec.NewPublicKey(&taprootKey.X, &taprootKey.Y)
	copy(outputKey[:], schnorr.SerializePubKey(q))
	yIsOdd = q.SerializeCompressed()[0] == 0x03
	return outputKey, yIsOdd, nil
}
