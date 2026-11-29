// Copyright (c) 2013-2022 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package txscript

import (
	"bytes"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2/internal/scriptcrypto"
	"github.com/btcsuite/btcd/wire/v2"
)

// This file holds the taproot (BIP 341/342) validation used by the script
// engine.  It works on raw bytes and reaches the curve only through
// internal/scriptcrypto; the exported, btcec-typed taproot API in taproot.go
// is built on top of it or kept separately for callers outside the engine.

// VerifyTaprootKeySpend attempts to verify a top-level taproot key spend,
// returning a non-nil error if the passed signature is invalid.  If a sigCache
// is passed in, then the sig cache will be consulted to skip full verification
// of a signature that has already been seen. Witness program here should be
// the 32-byte x-only schnorr output public key.
//
// NOTE: The TxSigHashes MUST be passed in and fully populated.
func VerifyTaprootKeySpend(witnessProgram []byte, rawSig []byte, tx *wire.MsgTx,
	inputIndex int, prevOuts PrevOutputFetcher, hashCache *TxSigHashes,
	sigCache *SigCache) error {

	return verifyTaprootKeySpend(
		witnessProgram, rawSig, tx, inputIndex,
		fetchInputPrevOut(tx, inputIndex, prevOuts), hashCache,
		sigCache,
	)
}

// verifyTaprootKeySpend is VerifyTaprootKeySpend over resolved previous
// outputs: prevOuts[inputIndex] is the output spent by the input (only read
// for SIGHASH_ANYONECANPAY).
func verifyTaprootKeySpend(witnessProgram []byte, rawSig []byte,
	tx *wire.MsgTx, inputIndex int, prevOuts []*wire.TxOut,
	hashCache *TxSigHashes, sigCache *SigCache) error {

	// First, we'll need to extract the public key from the witness
	// program.
	rawKey := witnessProgram

	// Extract the annex if it exists, so we can compute the proper
	// sighash below.
	var annex []byte
	witness := tx.TxIn[inputIndex].Witness
	if isAnnexedWitness(witness) {
		annex, _ = extractAnnex(witness)
	}

	// Now that we have the public key, we can create a new top-level
	// keyspend verifier that'll handle all the sighash and schnorr
	// specifics for us.
	keySpendVerifier, err := newTaprootSigVerifier(
		rawKey, rawSig, tx, inputIndex, prevOuts, sigCache,
		hashCache, annex,
	)
	if err != nil {
		return err
	}

	result := keySpendVerifier.Verify()
	if result.sigValid {
		return nil
	}

	return scriptError(ErrTaprootSigInvalid, "")
}

// controlBlockFields is a parsed control block with the internal key kept as
// its 32 raw x-only bytes.
type controlBlockFields struct {
	// internalKey is the x-only internal public key; it is known to
	// satisfy scriptcrypto.SchnorrPubKeyParse.
	internalKey []byte

	// outputKeyYIsOdd is the parity bit of the output key's y coordinate.
	outputKeyYIsOdd bool

	// leafVersion is the leaf version of the revealed script.
	leafVersion TapscriptLeafVersion

	// inclusionProof is the sequence of 32-byte merkle branch nodes.
	inclusionProof []byte
}

// parseControlBlockFields attempts to parse the raw bytes of a control block.
// An error is returned if the control block isn't well formed, or its internal
// key can't be parsed; in the latter case the error is the one
// scriptcrypto.SchnorrPubKeyParse reports.
func parseControlBlockFields(ctrlBlock []byte) (controlBlockFields, error) {
	// The control block minimally must contain 33 bytes (for the leaf
	// version and internal key) along with at least a single value
	// comprising the merkle proof. If not, then it's invalid.
	switch {
	// The control block must minimally have 33 bytes for the internal
	// public key and script leaf version.
	case len(ctrlBlock) < ControlBlockBaseSize:
		str := "min size is 33 bytes, control block is smaller"
		return controlBlockFields{}, scriptError(
			ErrControlBlockTooSmall, str,
		)

	// The control block can't be larger than a proof for the largest
	// possible tapscript merkle tree with 2^128 leaves.
	case len(ctrlBlock) > ControlBlockMaxSize:
		str := "max size is 4129, control block is larger"
		return controlBlockFields{}, scriptError(
			ErrControlBlockTooLarge, str,
		)

	// Ignoring the fixed sized portion, we expect the total number of
	// remaining bytes to be a multiple of the node size, which is 32
	// bytes.
	case (len(ctrlBlock)-ControlBlockBaseSize)%ControlBlockNodeSize != 0:
		str := "control block proof is not a multiple of 32"
		return controlBlockFields{}, scriptError(
			ErrControlBlockInvalidLength, str,
		)
	}

	// With the basic sanity checking complete, we can now parse the
	// control block.
	leafVersion := TapscriptLeafVersion(ctrlBlock[0] & TaprootLeafMask)

	// Extract the parity of the y coordinate of the internal key.
	var yIsOdd bool
	if ctrlBlock[0]&0x01 == 0x01 {
		yIsOdd = true
	}

	// Next, we'll check the public key, which is the 32 bytes following
	// the leaf version.
	rawKey := ctrlBlock[1:33]
	if err := scriptcrypto.SchnorrPubKeyParse(rawKey); err != nil {
		return controlBlockFields{}, err
	}

	// The rest of the bytes are the control block itself, which encodes a
	// merkle proof of inclusion.
	proofBytes := ctrlBlock[33:]

	return controlBlockFields{
		internalKey:     rawKey,
		outputKeyYIsOdd: yIsOdd,
		leafVersion:     leafVersion,
		inclusionProof:  proofBytes,
	}, nil
}

// tapLeafHash returns the tapleaf hash of a script with the given leaf
// version: h_tapleaf(leafVersion || compactSizeof(script) || script).
func tapLeafHash(leafVersion TapscriptLeafVersion, script []byte) chainhash.Hash {
	// The leaf encoding is: leafVersion || compactSizeof(script) ||
	// script, where compactSizeof returns the compact size needed to
	// encode the value.
	var leafEncoding bytes.Buffer

	_ = leafEncoding.WriteByte(byte(leafVersion))
	_ = wire.WriteVarBytes(&leafEncoding, 0, script)

	return scriptcrypto.TaggedHash(
		chainhash.TagTapLeaf, leafEncoding.Bytes(),
	)
}

// tapBranchHash takes the raw tap hashes of the right and left nodes and
// hashes them into a branch: h_tapbranch(min(l, r) || max(l, r)) in
// lexicographic order.
func tapBranchHash(l, r []byte) chainhash.Hash {
	if bytes.Compare(l[:], r[:]) > 0 {
		l, r = r, l
	}

	msg := make([]byte, 0, len(l)+len(r))
	msg = append(msg, l...)
	msg = append(msg, r...)

	return scriptcrypto.TaggedHash(chainhash.TagTapBranch, msg)
}

// tapscriptRootHash calculates the root hash of a tapscript tree given the
// revealed script, its leaf version and the inclusion proof of a control
// block (a multiple of 32 bytes).
func tapscriptRootHash(leafVersion TapscriptLeafVersion, inclusionProof,
	revealedScript []byte) []byte {

	// We'll start by creating a new tapleaf from the revealed script,
	// this'll serve as the initial hash we'll use to incrementally
	// reconstruct the merkle root using the control block elements.
	merkleAccumulator := tapLeafHash(leafVersion, revealedScript)

	// Now that we have our initial hash, we'll parse the control block one
	// node at a time to build up our merkle accumulator into the taproot
	// commitment.
	//
	// The control block is a series of nodes that serve as an inclusion
	// proof as we can start hashing with our leaf, with each internal
	// branch, until we reach the root.
	numNodes := len(inclusionProof) / ControlBlockNodeSize
	for nodeOffset := 0; nodeOffset < numNodes; nodeOffset++ {
		// Extract the new node using our index to serve as a 32-byte
		// offset.
		leafOffset := 32 * nodeOffset
		nextNode := inclusionProof[leafOffset : leafOffset+32]

		merkleAccumulator = tapBranchHash(merkleAccumulator[:], nextNode)
	}

	return merkleAccumulator[:]
}

// verifyTaprootLeafCommitmentFields attempts to verify a taproot commitment of
// the revealed script within the taprootWitnessProgram (an x-only public key)
// given the information included in the control block. An error is returned
// if the reconstructed taproot commitment (a function of the merkle root and
// the internal key) doesn't match the passed witness program.
func verifyTaprootLeafCommitmentFields(controlBlock *controlBlockFields,
	taprootWitnessProgram []byte, revealedScript []byte) error {

	// First, we'll calculate the root hash from the given proof and
	// revealed script.
	rootHash := tapscriptRootHash(
		controlBlock.leafVersion, controlBlock.inclusionProof,
		revealedScript,
	)

	// Next, we'll construct the final commitment (creating the external or
	// taproot output key) as a function of this commitment and the
	// included internal key: taprootKey = internalKey + (tPoint*G).  The
	// internal key was checked when the control block was parsed, so this
	// cannot fail.
	expectedWitnessProgram, derivedYIsOdd, err := scriptcrypto.TaprootOutputKey(
		controlBlock.internalKey, rootHash,
	)
	if err == scriptcrypto.ErrTapTweakOutOfRange {
		// BIP 341: a tweak that is not below the group order fails the
		// commitment check.
		return scriptError(ErrTaprootMerkleProofInvalid,
			"taproot tweak is not below the group order")
	}
	if err == scriptcrypto.ErrTapTweakInfinity {
		// BIP 341: a tweaked key at infinity fails the commitment
		// check.
		return scriptError(ErrTaprootMerkleProofInvalid,
			"taproot tweaked key is the point at infinity")
	}
	if err != nil {
		return err
	}

	// If we convert the taproot key to a witness program (we just need to
	// serialize the public key), then it should exactly match the witness
	// program passed in.
	if !bytes.Equal(expectedWitnessProgram[:], taprootWitnessProgram) {

		str := "derived witness program does not match the expected " +
			"witness program"
		return scriptError(ErrTaprootMerkleProofInvalid, str)
	}

	// Finally, we'll verify that the parity of the y coordinate of the
	// public key we've derived matches the control block.
	if controlBlock.outputKeyYIsOdd != derivedYIsOdd {
		str := "control block y parity does not match the derived output " +
			"key parity"
		return scriptError(ErrTaprootOutputKeyParityMismatch, str)
	}

	// Otherwise, if we reach here, the commitment opening is valid and
	// execution can continue.
	return nil
}
