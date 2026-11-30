// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package txscript

import (
	"crypto/sha256"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/wire/v2"
)

// runWithAndWithoutHashCache validates input idx of tx through NewEngine
// twice, once with a nil hashCache and once with a cache built by the
// caller, and returns both results.  It also checks that the engine built
// with a nil hashCache holds a cache equal to the caller-built one.
func runWithAndWithoutHashCache(t *testing.T, tx *wire.MsgTx, idx int,
	fetcher PrevOutputFetcher) (error, error) {

	t.Helper()

	prevOut := fetcher.FetchPrevOutput(tx.TxIn[idx].PreviousOutPoint)
	hashCache := NewTxSigHashes(tx, fetcher)

	vmNil, err := NewEngine(prevOut.PkScript, tx, idx,
		StandardVerifyFlags, nil, nil, prevOut.Value, fetcher)
	if err != nil {
		t.Fatalf("NewEngine with nil hashCache: %v", err)
	}
	if vmNil.hashCache == nil {
		t.Fatalf("NewEngine kept a nil hashCache")
	}
	if *vmNil.hashCache != *hashCache {
		t.Fatalf("NewEngine built a hashCache that differs from " +
			"NewTxSigHashes")
	}

	vmCache, err := NewEngine(prevOut.PkScript, tx, idx,
		StandardVerifyFlags, nil, hashCache, prevOut.Value, fetcher)
	if err != nil {
		t.Fatalf("NewEngine with hashCache: %v", err)
	}
	if vmCache.hashCache != hashCache {
		t.Fatalf("NewEngine replaced the caller's hashCache")
	}

	return vmNil.Execute(), vmCache.Execute()
}

// TestNewEngineBuildsHashCache checks that taproot key-path and script-path
// spends validated through NewEngine with a nil hashCache succeed and give
// the same result as with a caller-built cache, and that a corrupted
// signature fails the same way in both runs.
func TestNewEngineBuildsHashCache(t *testing.T) {
	t.Parallel()

	privKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	internalKey := privKey.PubKey()

	// Key path: a BIP 86 output.
	keyPathScript, err := PayToTaprootScript(
		ComputeTaprootKeyNoScript(internalKey),
	)
	if err != nil {
		t.Fatal(err)
	}

	// Script path: a single <key> OP_CHECKSIG leaf.
	builder := NewScriptBuilder()
	builder.AddData(schnorr.SerializePubKey(internalKey))
	builder.AddOp(OP_CHECKSIG)
	leafScript, err := builder.Script()
	if err != nil {
		t.Fatal(err)
	}
	tapLeaf := NewBaseTapLeaf(leafScript)
	tree := AssembleTaprootScriptTree(tapLeaf)
	controlBlock := tree.LeafMerkleProofs[0].ToControlBlock(internalKey)
	ctrlBlock, err := controlBlock.ToBytes()
	if err != nil {
		t.Fatal(err)
	}
	root := tree.RootNode.TapHash()
	scriptPathScript, err := PayToTaprootScript(
		ComputeTaprootOutputKey(internalKey, root[:]),
	)
	if err != nil {
		t.Fatal(err)
	}

	// A P2WSH OP_TRUE output, so the transaction also has a segwit v0
	// input.
	witnessScript := []byte{OP_TRUE}
	witnessHash := sha256.Sum256(witnessScript)
	p2wsh := append([]byte{OP_0, OP_DATA_32}, witnessHash[:]...)

	pkScripts := [][]byte{keyPathScript, scriptPathScript, p2wsh}
	values := []int64{40000, 50000, 60000}
	tx := wire.NewMsgTx(2)
	fetcher := NewMultiPrevOutFetcher(nil)
	for i, pkScript := range pkScripts {
		op := wire.OutPoint{Index: uint32(i)}
		tx.AddTxIn(&wire.TxIn{PreviousOutPoint: op})
		fetcher.AddPrevOut(op, &wire.TxOut{
			Value: values[i], PkScript: pkScript,
		})
	}
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{OP_TRUE}})
	tx.TxIn[2].Witness = wire.TxWitness{witnessScript}

	for _, hashType := range []SigHashType{
		SigHashDefault, SigHashAll | SigHashAnyOneCanPay,
	} {
		sigHashes := NewTxSigHashes(tx, fetcher)
		keySig, err := RawTxInTaprootSignature(tx, sigHashes, 0,
			values[0], keyPathScript, nil, hashType, privKey)
		if err != nil {
			t.Fatal(err)
		}
		leafSig, err := RawTxInTapscriptSignature(tx, sigHashes, 1,
			values[1], scriptPathScript, tapLeaf, hashType, privKey)
		if err != nil {
			t.Fatal(err)
		}

		tx.TxIn[0].Witness = wire.TxWitness{keySig}
		tx.TxIn[1].Witness = wire.TxWitness{
			leafSig, leafScript, ctrlBlock,
		}
		for idx, name := range []string{"key path", "script path",
			"p2wsh"} {

			errNil, errCache := runWithAndWithoutHashCache(
				t, tx, idx, fetcher,
			)
			if errNil != nil || errCache != nil {
				t.Fatalf("%s, hash type %v: nil cache: %v, "+
					"caller cache: %v", name, hashType,
					errNil, errCache)
			}
		}

		// Corrupt both signatures: both runs fail with the same
		// error code.
		badKeySig := append([]byte(nil), keySig...)
		badKeySig[0] ^= 1
		badLeafSig := append([]byte(nil), leafSig...)
		badLeafSig[0] ^= 1
		tx.TxIn[0].Witness = wire.TxWitness{badKeySig}
		tx.TxIn[1].Witness = wire.TxWitness{
			badLeafSig, leafScript, ctrlBlock,
		}
		for idx, name := range []string{"key path", "script path"} {
			errNil, errCache := runWithAndWithoutHashCache(
				t, tx, idx, fetcher,
			)
			if errNil == nil || errCache == nil {
				t.Fatalf("%s, hash type %v: corrupted "+
					"signature accepted", name, hashType)
			}
			if errNil.Error() != errCache.Error() {
				t.Fatalf("%s, hash type %v: nil cache: %v, "+
					"caller cache: %v", name, hashType,
					errNil, errCache)
			}
		}
	}
}

// TestNewEngineUnresolvedPrevOutsNoHashCache checks that a witness spend
// with no signature check still validates through NewEngine with a nil
// hashCache when the fetcher is nil or resolves only some previous outputs;
// the engine then keeps a nil hashCache.
func TestNewEngineUnresolvedPrevOutsNoHashCache(t *testing.T) {
	t.Parallel()

	witnessScript := []byte{OP_TRUE}
	witnessHash := sha256.Sum256(witnessScript)
	p2wsh := append([]byte{OP_0, OP_DATA_32}, witnessHash[:]...)

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Index: 0}})
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Index: 1}})
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{OP_TRUE}})
	tx.TxIn[0].Witness = wire.TxWitness{witnessScript}

	partial := NewMultiPrevOutFetcher(nil)
	partial.AddPrevOut(tx.TxIn[0].PreviousOutPoint, &wire.TxOut{
		Value: 5000, PkScript: p2wsh,
	})

	for _, fetcher := range []PrevOutputFetcher{nil, partial} {
		vm, err := NewEngine(p2wsh, tx, 0, StandardVerifyFlags, nil,
			nil, 5000, fetcher)
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		if vm.hashCache != nil {
			t.Fatalf("NewEngine built a hashCache from " +
				"unresolved previous outputs")
		}
		if err := vm.Execute(); err != nil {
			t.Fatalf("Execute: %v", err)
		}
	}
}
