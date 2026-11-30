// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package txscript

import (
	"crypto/sha256"
	"math"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/wire/v2"
)

// missingPrevOutSpends is a transaction with four signed witness inputs: a
// P2WSH <key> OP_CHECKSIG, a P2WSH 1-of-1 OP_CHECKMULTISIG, a taproot key
// path and a taproot <key> OP_CHECKSIG leaf, with the fetcher resolving all
// four previous outputs.
type missingPrevOutSpends struct {
	tx       *wire.MsgTx
	fetcher  *MultiPrevOutFetcher
	prevOuts []*wire.TxOut
}

// newMissingPrevOutSpends builds the transaction of missingPrevOutSpends and
// signs input i with the hash type hashTypes[i].
func newMissingPrevOutSpends(t *testing.T,
	hashTypes [4]SigHashType) *missingPrevOutSpends {

	t.Helper()

	privKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubKey := privKey.PubKey().SerializeCompressed()

	checkSigScript := append(
		append([]byte{OP_DATA_33}, pubKey...), OP_CHECKSIG,
	)
	multiSigScript := append(
		append([]byte{OP_1, OP_DATA_33}, pubKey...),
		OP_1, OP_CHECKMULTISIG,
	)
	p2wsh := func(script []byte) []byte {
		h := sha256.Sum256(script)
		return append([]byte{OP_0, OP_DATA_32}, h[:]...)
	}

	internalKey := privKey.PubKey()
	keyPathScript, err := PayToTaprootScript(
		ComputeTaprootKeyNoScript(internalKey),
	)
	if err != nil {
		t.Fatal(err)
	}
	leafScript := append(
		append([]byte{OP_DATA_32}, schnorr.SerializePubKey(internalKey)...),
		OP_CHECKSIG,
	)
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

	pkScripts := [][]byte{
		p2wsh(checkSigScript), p2wsh(multiSigScript), keyPathScript,
		scriptPathScript,
	}
	s := &missingPrevOutSpends{
		tx:      wire.NewMsgTx(2),
		fetcher: NewMultiPrevOutFetcher(nil),
	}
	for i, pkScript := range pkScripts {
		op := wire.OutPoint{Index: uint32(i)}
		prevOut := &wire.TxOut{
			Value: int64(10000 * (i + 1)), PkScript: pkScript,
		}
		s.tx.AddTxIn(&wire.TxIn{PreviousOutPoint: op})
		s.tx.AddTxOut(&wire.TxOut{
			Value: 1000, PkScript: []byte{OP_TRUE},
		})
		s.fetcher.AddPrevOut(op, prevOut)
		s.prevOuts = append(s.prevOuts, prevOut)
	}

	sigHashes := NewTxSigHashes(s.tx, s.fetcher)
	sig0, err := RawTxInWitnessSignature(s.tx, sigHashes, 0,
		s.prevOuts[0].Value, checkSigScript, hashTypes[0], privKey)
	if err != nil {
		t.Fatal(err)
	}
	sig1, err := RawTxInWitnessSignature(s.tx, sigHashes, 1,
		s.prevOuts[1].Value, multiSigScript, hashTypes[1], privKey)
	if err != nil {
		t.Fatal(err)
	}
	sig2, err := RawTxInTaprootSignature(s.tx, sigHashes, 2,
		s.prevOuts[2].Value, keyPathScript, nil, hashTypes[2], privKey)
	if err != nil {
		t.Fatal(err)
	}
	sig3, err := RawTxInTapscriptSignature(s.tx, sigHashes, 3,
		s.prevOuts[3].Value, scriptPathScript, tapLeaf, hashTypes[3],
		privKey)
	if err != nil {
		t.Fatal(err)
	}

	s.tx.TxIn[0].Witness = wire.TxWitness{sig0, checkSigScript}
	s.tx.TxIn[1].Witness = wire.TxWitness{nil, sig1, multiSigScript}
	s.tx.TxIn[2].Witness = wire.TxWitness{sig2}
	s.tx.TxIn[3].Witness = wire.TxWitness{sig3, leafScript, ctrlBlock}

	return s
}

// execute validates input idx with a nil hashCache and the given fetcher.
func (s *missingPrevOutSpends) execute(t *testing.T, idx int,
	fetcher PrevOutputFetcher) error {

	t.Helper()

	vm, err := NewEngine(s.prevOuts[idx].PkScript, s.tx, idx,
		StandardVerifyFlags, nil, nil, s.prevOuts[idx].Value, fetcher)
	if err != nil {
		t.Fatalf("NewEngine, input %d: %v", idx, err)
	}
	return vm.Execute()
}

// onlyInputFetcher returns a fetcher resolving only the previous output of
// input idx.
func (s *missingPrevOutSpends) onlyInputFetcher(idx int) PrevOutputFetcher {
	f := NewMultiPrevOutFetcher(nil)
	f.AddPrevOut(s.tx.TxIn[idx].PreviousOutPoint, s.prevOuts[idx])
	return f
}

// TestMissingPrevOutSignaturePaths checks that the signature paths return an
// error when the engine has no hash cache and a previous output they read is
// unresolved: ErrMissingPrevOut on the segwit v0 OP_CHECKSIG and
// OP_CHECKMULTISIG paths, and the taproot signature failures on the key path
// and in tapscript.  A taproot SIGHASH_SINGLE|SIGHASH_ANYONECANPAY signature
// reads only the signed input's previous output, and still validates when
// only that one resolves.
func TestMissingPrevOutSignaturePaths(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		hashTypes [4]SigHashType
	}{{
		name: "all",
		hashTypes: [4]SigHashType{
			SigHashAll, SigHashAll, SigHashDefault, SigHashDefault,
		},
	}, {
		name: "all|anyonecanpay",
		hashTypes: [4]SigHashType{
			SigHashAll | SigHashAnyOneCanPay,
			SigHashAll | SigHashAnyOneCanPay,
			SigHashAll | SigHashAnyOneCanPay,
			SigHashAll | SigHashAnyOneCanPay,
		},
	}, {
		name: "single|anyonecanpay",
		hashTypes: [4]SigHashType{
			SigHashSingle | SigHashAnyOneCanPay,
			SigHashSingle | SigHashAnyOneCanPay,
			SigHashSingle | SigHashAnyOneCanPay,
			SigHashSingle | SigHashAnyOneCanPay,
		},
	}}

	for _, test := range tests {
		s := newMissingPrevOutSpends(t, test.hashTypes)

		// With every previous output resolved, every input validates.
		for idx := range s.tx.TxIn {
			if err := s.execute(t, idx, s.fetcher); err != nil {
				t.Fatalf("%s, input %d, all resolved: %v",
					test.name, idx, err)
			}
		}

		singleACP := test.hashTypes[2] ==
			SigHashSingle|SigHashAnyOneCanPay
		for idx := range s.tx.TxIn {
			for _, fetcher := range []PrevOutputFetcher{
				nil, s.onlyInputFetcher(idx),
			} {
				err := s.execute(t, idx, fetcher)
				switch {
				case idx < 2:
					if !IsErrorCode(err, ErrMissingPrevOut) {
						t.Fatalf("%s, input %d: got %v, "+
							"want ErrMissingPrevOut",
							test.name, idx, err)
					}

				case singleACP && fetcher != nil:
					if err != nil {
						t.Fatalf("%s, input %d: %v",
							test.name, idx, err)
					}

				case idx == 2:
					if !IsErrorCode(err, ErrTaprootSigInvalid) {
						t.Fatalf("%s, input %d: got %v, "+
							"want ErrTaprootSigInvalid",
							test.name, idx, err)
					}

				default:
					if !IsErrorCode(err, ErrNullFail) {
						t.Fatalf("%s, input %d: got %v, "+
							"want ErrNullFail",
							test.name, idx, err)
					}
				}
			}
		}
	}
}

// TestMissingPrevOutSighashes checks the sighash helpers directly:
// newTxSigHashes returns nil when it would read an unresolved previous
// output and builds the cache otherwise, coinbase-shaped inputs included, and
// CalcTaprootSignatureHash returns ErrMissingPrevOut for a nil cache or an
// unresolved previous output the hash type reads.
func TestMissingPrevOutSighashes(t *testing.T) {
	t.Parallel()

	coinbaseShaped := wire.OutPoint{Index: math.MaxUint32}
	witnessScript := []byte{OP_TRUE}
	witnessHash := sha256.Sum256(witnessScript)
	p2wsh := append([]byte{OP_0, OP_DATA_32}, witnessHash[:]...)
	p2tr := append([]byte{OP_1, OP_DATA_32}, make([]byte, 32)...)

	// Coinbase-shaped inputs only: no previous output is read.
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: coinbaseShaped})
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{OP_TRUE}})
	if NewTxSigHashes(tx, nil) == nil {
		t.Fatalf("no cache for coinbase-shaped inputs")
	}

	// A segwit v0 input next to a coinbase-shaped one: only the former's
	// previous output is read.
	op := wire.OutPoint{Index: 0}
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: op})
	v0Only := NewMultiPrevOutFetcher(nil)
	v0Only.AddPrevOut(op, &wire.TxOut{Value: 5000, PkScript: p2wsh})
	if NewTxSigHashes(tx, nil) != nil {
		t.Fatalf("cache built with an unresolved previous output")
	}
	if NewTxSigHashes(tx, v0Only) == nil {
		t.Fatalf("no cache with the read previous output resolved")
	}

	// A taproot input: every previous output is read, the
	// coinbase-shaped input's included.
	v1Only := NewMultiPrevOutFetcher(nil)
	v1Only.AddPrevOut(op, &wire.TxOut{Value: 5000, PkScript: p2tr})
	if NewTxSigHashes(tx, v1Only) != nil {
		t.Fatalf("cache built with an unresolved previous output")
	}
	v1Only.AddPrevOut(coinbaseShaped, &wire.TxOut{
		Value: 0, PkScript: []byte{OP_TRUE},
	})
	sigHashes := NewTxSigHashes(tx, v1Only)
	if sigHashes == nil {
		t.Fatalf("no cache with every previous output resolved")
	}

	_, err := CalcTaprootSignatureHash(nil, SigHashDefault, tx, 1, v1Only)
	if !IsErrorCode(err, ErrMissingPrevOut) {
		t.Fatalf("nil cache: got %v, want ErrMissingPrevOut", err)
	}
	_, err = CalcTaprootSignatureHash(
		nil, SigHashAll|SigHashAnyOneCanPay, tx, 1, v1Only,
	)
	if !IsErrorCode(err, ErrMissingPrevOut) {
		t.Fatalf("nil cache: got %v, want ErrMissingPrevOut", err)
	}
	_, err = CalcTaprootSignatureHash(
		sigHashes, SigHashAll|SigHashAnyOneCanPay, tx, 1, nil,
	)
	if !IsErrorCode(err, ErrMissingPrevOut) {
		t.Fatalf("nil fetcher: got %v, want ErrMissingPrevOut", err)
	}
	_, err = CalcTaprootSignatureHash(
		nil, SigHashNone|SigHashAnyOneCanPay, tx, 1, v1Only,
	)
	if err != nil {
		t.Fatalf("SIGHASH_NONE|SIGHASH_ANYONECANPAY: %v", err)
	}
}

// TestMissingPrevOutCoinbaseShapedWitnessV0 checks that a segwit v0
// OP_CHECKSIG spend whose inputs are all coinbase-shaped validates with a nil
// fetcher and a nil hashCache: the BIP 143 midstate reads no previous
// output, so the cache built on the signature path needs none.
func TestMissingPrevOutCoinbaseShapedWitnessV0(t *testing.T) {
	t.Parallel()

	privKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubKey := privKey.PubKey().SerializeCompressed()
	script := append(append([]byte{OP_DATA_33}, pubKey...), OP_CHECKSIG)
	h := sha256.Sum256(script)
	pkScript := append([]byte{OP_0, OP_DATA_32}, h[:]...)

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{Index: math.MaxUint32},
	})
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{OP_TRUE}})

	sigHashes := NewTxSigHashes(tx, nil)
	sig, err := RawTxInWitnessSignature(tx, sigHashes, 0, 5000, script,
		SigHashAll, privKey)
	if err != nil {
		t.Fatal(err)
	}
	tx.TxIn[0].Witness = wire.TxWitness{sig, script}

	vm, err := NewEngine(pkScript, tx, 0, StandardVerifyFlags, nil, nil,
		5000, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if vm.hashCache != nil {
		t.Fatalf("NewEngine built a hashCache with a nil fetcher")
	}
	if err := vm.Execute(); err != nil {
		t.Fatalf("Execute: %v", err)
	}

	// The same spend with a non-coinbase-shaped outpoint reads its
	// previous output.
	tx.TxIn[0].PreviousOutPoint = wire.OutPoint{Index: 0}
	vm, err = NewEngine(pkScript, tx, 0, StandardVerifyFlags, nil, nil,
		5000, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if err := vm.Execute(); !IsErrorCode(err, ErrMissingPrevOut) {
		t.Fatalf("got %v, want ErrMissingPrevOut", err)
	}
}
