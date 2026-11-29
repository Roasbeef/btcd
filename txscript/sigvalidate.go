// Copyright (c) 2013-2022 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package txscript

import (
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/txscript/v2/internal/scriptcrypto"
	"github.com/btcsuite/btcd/wire/v2"
)

// schnorrSignatureSize is the size of a BIP 340 signature without a sighash
// type byte.
const schnorrSignatureSize = 64

// errECDSAParse is returned when an ECDSA public key or signature fails to
// parse.  Like the parse errors it replaces, it is not a script Error, so the
// checksig opcodes treat it as a failed signature rather than a script
// failure.
var errECDSAParse = errors.New("ecdsa public key or signature does not parse")

// sigVerifierKind identifies which of the signature validation contexts a
// sigVerifier performs.  At this point in Bitcoin's history, there're four
// possible sig validation contexts: pre-segwit, segwit v0, segwit v1 (taproot
// key spend validation, see taprootSigVerifier), and the base tapscript
// verification.  Tapscript additionally treats public keys of unknown type as
// always valid.
type sigVerifierKind uint8

const (
	// sigVerifierNone is the zero value.  It is never selected for a
	// signature check that is reached; verifying with it panics.
	sigVerifierNone sigVerifierKind = iota

	// sigVerifierBase verifies an ECDSA signature against the legacy
	// (pre-segwit) sighash, after removing the signature from the script
	// code.
	sigVerifierBase

	// sigVerifierSegwitV0 verifies an ECDSA signature against the BIP 143
	// (segwit v0) sighash.
	sigVerifierSegwitV0

	// sigVerifierTapscript verifies a BIP 340 signature against the BIP 342
	// (tapscript) sighash for a 32-byte public key.
	sigVerifierTapscript

	// sigVerifierTapscriptUnknownKey is the BIP 342 rule for public keys
	// that are neither empty nor 32 bytes: the check succeeds.
	sigVerifierTapscriptUnknownKey
)

// sigVerifier is the concrete signature verifier used by the checksig
// opcodes.  kind selects the validation context; only the fields that context
// uses are populated:
//
//   - sigVerifierBase, sigVerifierSegwitV0: base
//   - sigVerifierTapscript: taproot and vm
//   - sigVerifierTapscriptUnknownKey: none
type sigVerifier struct {
	kind sigVerifierKind

	base baseSigVerifier

	taproot taprootSigVerifier

	vm *Engine
}

// Verify returns whether or not the signature verifier context deems the
// signature to be valid for the given context.
func (v *sigVerifier) Verify() verifyResult {
	switch v.kind {
	case sigVerifierBase:
		return v.base.Verify()

	case sigVerifierSegwitV0:
		return v.base.verifySegwitV0()

	case sigVerifierTapscript:
		return v.verifyTapscript()

	case sigVerifierTapscriptUnknownKey:
		// An unknown public key version is treated as valid.
		return verifyResult{
			sigValid: true,
		}

	default:
		panic("txscript: signature check with no verifier selected")
	}
}

type verifyResult struct {
	sigValid bool
}

// baseSigVerifier is used to verify signatures for the _base_ system, meaning
// ECDSA signatures encoded in DER or BER encoding.
type baseSigVerifier struct {
	vm *Engine

	// strictDER selects the DER (rather than BER) signature parser.
	strictDER bool

	fullSigBytes []byte

	sigBytes []byte
	pkBytes  []byte

	subScript []byte

	hashType SigHashType
}

// parseBaseSigAndPubkey attempts to parse a signature and public key according
// to the base consensus rules, which expect an 33-byte public key and DER or
// BER encoded signature.  It returns the sighash type and whether the DER
// parser was used.
func parseBaseSigAndPubkey(pkBytes, fullSigBytes []byte,
	vm *Engine) (SigHashType, bool, error) {

	strictEncoding := vm.hasFlag(ScriptVerifyStrictEncoding) ||
		vm.hasFlag(ScriptVerifyDERSignatures)

	// Trim off hashtype from the signature string and check if the
	// signature and pubkey conform to the strict encoding requirements
	// depending on the flags.
	//
	// NOTE: When the strict encoding flags are set, any errors in the
	// signature or public encoding here result in an immediate script error
	// (and thus no result bool is pushed to the data stack).  This differs
	// from the logic below where any errors in parsing the signature is
	// treated as the signature failure resulting in false being pushed to
	// the data stack.  This is required because the more general script
	// validation consensus rules do not have the new strict encoding
	// requirements enabled by the flags.
	hashType := SigHashType(fullSigBytes[len(fullSigBytes)-1])
	sigBytes := fullSigBytes[:len(fullSigBytes)-1]
	if err := vm.checkHashTypeEncoding(hashType); err != nil {
		return 0, false, err
	}
	if err := vm.checkSignatureEncoding(sigBytes); err != nil {
		return 0, false, err
	}
	if err := vm.checkPubKeyEncoding(pkBytes); err != nil {
		return 0, false, err
	}

	// First, parse the public key, which we expect to be in the proper
	// encoding.
	if !scriptcrypto.ECDSAPubKeyParses(pkBytes) {
		return 0, false, errECDSAParse
	}

	// Next, parse the signature which should be in DER or BER depending on
	// the active script flags.
	var sigParses bool
	if strictEncoding {
		sigParses = scriptcrypto.ECDSASignatureParsesDER(sigBytes)
	} else {
		sigParses = scriptcrypto.ECDSASignatureParsesBER(sigBytes)
	}
	if !sigParses {
		return 0, false, errECDSAParse
	}

	return hashType, strictEncoding, nil
}

// parseBaseSigVerifier parses the signature and public key for an ECDSA
// check and captures the context needed to verify it.  An error is returned if
// the signature, sighash, or public key aren't correctly encoded.
func parseBaseSigVerifier(pkBytes, fullSigBytes []byte,
	vm *Engine) (baseSigVerifier, error) {

	hashType, strictDER, err := parseBaseSigAndPubkey(
		pkBytes, fullSigBytes, vm,
	)
	if err != nil {
		return baseSigVerifier{}, err
	}

	// Get script starting from the most recent OP_CODESEPARATOR.
	subScript := vm.subScript()

	return baseSigVerifier{
		vm:           vm,
		strictDER:    strictDER,
		pkBytes:      pkBytes,
		sigBytes:     fullSigBytes[:len(fullSigBytes)-1],
		subScript:    subScript,
		hashType:     hashType,
		fullSigBytes: fullSigBytes,
	}, nil
}

// newBaseSigVerifier returns a new instance of the base signature verifier. An
// error is returned if the signature, sighash, or public key aren't correctly
// encoded.
func newBaseSigVerifier(pkBytes, fullSigBytes []byte,
	vm *Engine) (sigVerifier, error) {

	base, err := parseBaseSigVerifier(pkBytes, fullSigBytes, vm)
	if err != nil {
		return sigVerifier{}, err
	}

	return sigVerifier{kind: sigVerifierBase, base: base}, nil
}

// sigCheckKind selects the signature scheme (and ECDSA parser) of a sigCheck.
type sigCheckKind uint8

const (
	// sigCheckECDSABER is an ECDSA check with the lax (BER) parser.
	sigCheckECDSABER sigCheckKind = iota

	// sigCheckECDSADER is an ECDSA check with the strict (DER) parser.
	sigCheckECDSADER

	// sigCheckSchnorr is a BIP 340 Schnorr check.
	sigCheckSchnorr
)

// ecdsaSigCheckKind returns the ECDSA check kind for the parser selected by
// the strict encoding flags.
func ecdsaSigCheckKind(strictDER bool) sigCheckKind {
	if strictDER {
		return sigCheckECDSADER
	}
	return sigCheckECDSABER
}

// sigCheck is one signature verification the engine performs: sig is a
// signature over sigHash under pubKey.  cacheSig is the signature encoding the
// signature cache keys on, and determines sig: for ECDSA it is sig itself (the
// signature without its sighash type byte), for Schnorr it is the full witness
// signature, sig or sig followed by a sighash type byte.
//
// By the time a sigCheck is made, pubKey and sig are already known to parse
// (with the parser kind selects), as the engine checks that first.
type sigCheck struct {
	kind     sigCheckKind
	pubKey   []byte
	sig      []byte
	cacheSig []byte
	sigHash  []byte
}

// verifySigCheck is the consensus signature check.  It is a pure function of
// the check: it consults no cache and has no side effects.
func verifySigCheck(c *sigCheck) bool {
	switch c.kind {
	case sigCheckECDSADER:
		return scriptcrypto.ECDSAVerifyDER(c.pubKey, c.sig, c.sigHash)
	case sigCheckSchnorr:
		return scriptcrypto.SchnorrVerify(c.pubKey, c.sig, c.sigHash)
	default:
		return scriptcrypto.ECDSAVerifyBER(c.pubKey, c.sig, c.sigHash)
	}
}

// checkSignature performs a signature check for the engine.  Without a cache
// it is exactly verifySigCheck; with one, the result comes from
// (*SigCache).checkSignature, which returns the same value (see there).  This
// is the only place the script engine touches a SigCache.
func checkSignature(sigCache *SigCache, c *sigCheck) bool {
	if sigCache == nil {
		return verifySigCheck(c)
	}
	return sigCache.checkSignature(c)
}

// verifySig attempts to verify the signature given the computed sighash. A nil
// error is returned if the signature is valid.
func (b *baseSigVerifier) verifySig(sigHash []byte) bool {
	return checkSignature(b.vm.sigCache, &sigCheck{
		kind:     ecdsaSigCheckKind(b.strictDER),
		pubKey:   b.pkBytes,
		sig:      b.sigBytes,
		cacheSig: b.sigBytes,
		sigHash:  sigHash,
	})
}

// Verify returns whether or not the signature verifier context deems the
// signature to be valid for the given context, using the legacy sighash.
func (b *baseSigVerifier) Verify() verifyResult {
	// Remove the signature since there is no way for a signature
	// to sign itself. The opcode already applied script-code policy
	// before constructing this verifier.
	subScript, _ := removeOpcodeByData(b.subScript, b.fullSigBytes)

	sigHash := calcSignatureHash(
		subScript, b.hashType, &b.vm.tx, b.vm.txIdx,
	)

	return verifyResult{
		sigValid: b.verifySig(sigHash),
	}
}

// newBaseSegwitSigVerifier returns a new instance of the base segwit verifier.
// The only difference between this and the base verifier is how the sighash is
// computed.
func newBaseSegwitSigVerifier(pkBytes, fullSigBytes []byte,
	vm *Engine) (sigVerifier, error) {

	base, err := parseBaseSigVerifier(pkBytes, fullSigBytes, vm)
	if err != nil {
		return sigVerifier{}, err
	}

	return sigVerifier{kind: sigVerifierSegwitV0, base: base}, nil
}

// verifySegwitV0 returns true if the signature verifier context deems the
// signature to be valid for the given context, using the BIP 143 sighash.
func (s *baseSigVerifier) verifySegwitV0() verifyResult {
	var sigHashes *TxSigHashes
	if s.vm.hashCache != nil {
		sigHashes = s.vm.hashCache
	} else {
		sigHashes = newTxSigHashes(&s.vm.tx, s.vm.prevOuts)
	}

	sigHash, err := calcWitnessSignatureHashRaw(
		s.subScript, sigHashes, s.hashType, &s.vm.tx, s.vm.txIdx,
		s.vm.inputAmount,
	)
	if err != nil {
		// TODO(roasbeef): this doesn't need to return an error, should
		// instead be further up the stack? this only returns an error
		// if the input index is greater than the number of inputs
		return verifyResult{}
	}

	return verifyResult{
		sigValid: s.verifySig(sigHash),
	}
}

// taprootSigVerifier verifies signatures according to the segwit v1 rules,
// which are described in BIP 341.
type taprootSigVerifier struct {
	pkBytes []byte

	fullSigBytes []byte

	// sigBytes is the 64-byte signature without the sighash type byte.
	sigBytes []byte

	hashType SigHashType

	sigCache  *SigCache
	hashCache *TxSigHashes

	tx *wire.MsgTx

	inputIndex int

	annex []byte

	// prevOuts[inputIndex] is the output spent by the input.
	prevOuts []*wire.TxOut
}

// parseTaprootSigAndPubKey attempts to parse the public key and signature for
// a taproot spend that may be a keyspend or script path spend. This function
// returns an error if the pubkey is invalid, or the sig is.  On success it
// returns the 64-byte signature and the sighash type.
func parseTaprootSigAndPubKey(pkBytes, rawSig []byte,
) ([]byte, SigHashType, error) {

	// Now that we have the raw key, we'll check that it parses as a schnorr
	// public key.
	if err := scriptcrypto.SchnorrPubKeyParse(pkBytes); err != nil {
		return nil, 0, err
	}

	// Next, we'll parse the signature, which may or may not be appended
	// with the desired sighash flag.
	var sigHashType SigHashType
	switch {
	// If the signature is exactly 64 bytes, then we know we're using the
	// implicit SIGHASH_DEFAULT sighash type.
	case len(rawSig) == schnorrSignatureSize:
		// First, parse out the signature which is just the raw sig itself.
		if err := scriptcrypto.SchnorrSignatureParse(rawSig); err != nil {
			return nil, 0, err
		}

		// If the sig is 64 bytes, then we'll assume that it's the
		// default sighash type, which is actually an alias for
		// SIGHASH_ALL.
		sigHashType = SigHashDefault

	// Otherwise, if this is a signature, with a sighash looking byte
	// appended that isn't all zero, then we'll extract the sighash from
	// the end of the signature.
	case len(rawSig) == schnorrSignatureSize+1 && rawSig[64] != 0:
		// Extract the sighash type, then snip off the last byte so we can
		// parse the signature.
		sigHashType = SigHashType(rawSig[schnorrSignatureSize])

		rawSig = rawSig[:schnorrSignatureSize]
		if err := scriptcrypto.SchnorrSignatureParse(rawSig); err != nil {
			return nil, 0, err
		}

	// Otherwise, this is an invalid signature, so we need to bail out.
	default:
		str := fmt.Sprintf("invalid sig len: %v", len(rawSig))
		return nil, 0, scriptError(ErrInvalidTaprootSigLen, str)
	}

	return rawSig, sigHashType, nil
}

// newTaprootSigVerifier returns a new instance of a taproot sig verifier given
// the necessary contextual information.
func newTaprootSigVerifier(pkBytes []byte, fullSigBytes []byte,
	tx *wire.MsgTx, inputIndex int, prevOuts []*wire.TxOut,
	sigCache *SigCache, hashCache *TxSigHashes,
	annex []byte) (*taprootSigVerifier, error) {

	sigBytes, sigHashType, err := parseTaprootSigAndPubKey(
		pkBytes, fullSigBytes,
	)
	if err != nil {
		return nil, err
	}

	return &taprootSigVerifier{
		pkBytes:      pkBytes,
		sigBytes:     sigBytes,
		fullSigBytes: fullSigBytes,
		hashType:     sigHashType,
		tx:           tx,
		inputIndex:   inputIndex,
		prevOuts:     prevOuts,
		sigCache:     sigCache,
		hashCache:    hashCache,
		annex:        annex,
	}, nil
}

// verifySig attempts to verify a BIP 340 signature using the internal public
// key and signature, and the passed sigHash as the message digest.
func (t *taprootSigVerifier) verifySig(sigHash []byte) bool {
	return checkSignature(t.sigCache, &sigCheck{
		kind:     sigCheckSchnorr,
		pubKey:   t.pkBytes,
		sig:      t.sigBytes,
		cacheSig: t.fullSigBytes,
		sigHash:  sigHash,
	})
}

// Verify returns whether or not the signature verifier context deems the
// signature to be valid for the given context, using the BIP 341 key spend
// sighash.
func (t *taprootSigVerifier) Verify() verifyResult {
	var opts []TaprootSigHashOption
	if t.annex != nil {
		opts = append(opts, WithAnnex(t.annex))
	}

	// Before we attempt to verify the signature, we'll need to first
	// compute the sighash based on the input and tx information.
	sigHash, err := calcTaprootSignatureHashRaw(
		t.hashCache, t.hashType, t.tx, t.inputIndex, t.prevOuts,
		opts...,
	)
	if err != nil {
		// TODO(roasbeef): propagate the error here?
		return verifyResult{}
	}

	return verifyResult{
		sigValid: t.verifySig(sigHash),
	}
}

// checkTapscriptPubKeyEncoding applies the tapscript key-type rules before an
// opcode handles an empty signature. Empty keys always fail, while unknown key
// types remain valid under consensus unless the policy flag rejects them.
func (vm *Engine) checkTapscriptPubKeyEncoding(pkBytes []byte) error {
	switch {
	case len(pkBytes) == 0:
		return scriptError(ErrTaprootPubkeyIsEmpty, "")

	case len(pkBytes) != 32 &&
		vm.hasFlag(ScriptVerifyDiscourageUpgradeablePubkeyType):

		str := fmt.Sprintf("pubkey of length %v was used", len(pkBytes))
		return scriptError(ErrDiscourageUpgradeablePubKeyType, str)
	}

	return nil
}

// newBaseTapscriptSigVerifier returns a verifier for a tapscript spend.
// Callers must first apply checkTapscriptPubKeyEncoding and handle empty
// signatures. For 32-byte keys, malformed keys or signatures return an error.
// Other permitted key types verify successfully without parsing.
func newBaseTapscriptSigVerifier(pkBytes, rawSig []byte,
	vm *Engine) (sigVerifier, error) {

	switch len(pkBytes) {
	// If the public key is 32 byte as we expect, then we'll parse things
	// as normal.
	case 32:
		baseTaprootVerifier, err := newTaprootSigVerifier(
			pkBytes, rawSig, &vm.tx, vm.txIdx, vm.prevOuts,
			vm.sigCache, vm.hashCache, vm.taprootCtx.annex,
		)
		if err != nil {
			return sigVerifier{}, err
		}

		return sigVerifier{
			kind:    sigVerifierTapscript,
			taproot: *baseTaprootVerifier,
			vm:      vm,
		}, nil

	// Otherwise, we consider this to be an unknown public key, which means
	// that we'll just assume the sig to be valid. Callers already checked
	// the key-type policy before handling empty signatures.
	default:
		return sigVerifier{kind: sigVerifierTapscriptUnknownKey}, nil
	}
}

// verifyTapscript returns whether or not the signature verifier context deems
// the signature to be valid for the given context, using the BIP 342 tapscript
// sighash.
func (v *sigVerifier) verifyTapscript() verifyResult {
	b := &v.taproot

	var opts []TaprootSigHashOption
	opts = append(opts, WithBaseTapscriptVersion(
		v.vm.taprootCtx.codeSepPos, v.vm.taprootCtx.tapLeafHash[:],
	))

	if v.vm.taprootCtx.annex != nil {
		opts = append(opts, WithAnnex(v.vm.taprootCtx.annex))
	}

	// Otherwise, we'll compute the sighash using the tapscript message
	// extensions and return the outcome.
	sigHash, err := calcTaprootSignatureHashRaw(
		b.hashCache, b.hashType, b.tx, b.inputIndex, b.prevOuts,
		opts...,
	)
	if err != nil {
		// TODO(roasbeef): propagate the error here?
		return verifyResult{}
	}

	return verifyResult{
		sigValid: b.verifySig(sigHash),
	}
}
