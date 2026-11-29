// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package txscript

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/rand"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
)

// countingFetcher wraps a fetcher and counts calls per outpoint.
type countingFetcher struct {
	inner PrevOutputFetcher
	calls map[wire.OutPoint]int
	total int
}

func (c *countingFetcher) FetchPrevOutput(op wire.OutPoint) *wire.TxOut {
	c.calls[op]++
	c.total++
	return c.inner.FetchPrevOutput(op)
}

// oldNewTxSigHashes is NewTxSigHashes as it was before it was built on a
// resolved prevout slice: it fetched lazily, skipped coinbase outpoints in the
// classification loop and stopped it early.
func oldNewTxSigHashes(tx *wire.MsgTx, inputFetcher PrevOutputFetcher) *TxSigHashes {
	var (
		sigHashes TxSigHashes
		zeroHash  chainhash.Hash
	)
	var hasV0Inputs, hasV1Inputs bool
	for _, txIn := range tx.TxIn {
		outpoint := txIn.PreviousOutPoint
		if outpoint.Index == math.MaxUint32 && outpoint.Hash == zeroHash {
			hasV0Inputs = true
			continue
		}
		prevOut := inputFetcher.FetchPrevOutput(outpoint)
		if IsPayToTaproot(prevOut.PkScript) {
			hasV1Inputs = true
		} else {
			hasV0Inputs = true
		}
		if hasV0Inputs && hasV1Inputs {
			break
		}
	}
	sigHashes.HashPrevOutsV1 = calcHashPrevOuts(tx)
	sigHashes.HashSequenceV1 = calcHashSequence(tx)
	sigHashes.HashOutputsV1 = calcHashOutputs(tx)
	if hasV0Inputs {
		sigHashes.HashPrevOutsV0 = chainhash.HashH(sigHashes.HashPrevOutsV1[:])
		sigHashes.HashSequenceV0 = chainhash.HashH(sigHashes.HashSequenceV1[:])
		sigHashes.HashOutputsV0 = chainhash.HashH(sigHashes.HashOutputsV1[:])
	}
	if hasV1Inputs {
		var b bytes.Buffer
		for _, txIn := range tx.TxIn {
			prevOut := inputFetcher.FetchPrevOutput(txIn.PreviousOutPoint)
			_ = binary.Write(&b, binary.LittleEndian, prevOut.Value)
		}
		sigHashes.HashInputAmountsV1 = chainhash.HashH(b.Bytes())
		b.Reset()
		for _, txIn := range tx.TxIn {
			prevOut := inputFetcher.FetchPrevOutput(txIn.PreviousOutPoint)
			_ = wire.WriteVarBytes(&b, 0, prevOut.PkScript)
		}
		sigHashes.HashInputScriptsV1 = chainhash.HashH(b.Bytes())
	}
	return &sigHashes
}

// randomPrevOutTx returns a random transaction whose inputs spend a mix of
// taproot, segwit v0, legacy and coinbase-like outpoints, with a fetcher for
// them.
func randomPrevOutTx(rng *rand.Rand) (*wire.MsgTx, *MultiPrevOutFetcher) {
	tx := wire.NewMsgTx(2)
	fetcher := NewMultiPrevOutFetcher(nil)
	for i := 0; i < 1+rng.Intn(6); i++ {
		var op wire.OutPoint
		rng.Read(op.Hash[:])
		op.Index = rng.Uint32()
		if rng.Intn(5) == 0 {
			op = wire.OutPoint{Index: math.MaxUint32}
		}
		tx.AddTxIn(&wire.TxIn{PreviousOutPoint: op, Sequence: rng.Uint32()})

		var pkScript []byte
		switch rng.Intn(3) {
		case 0:
			pkScript = append([]byte{OP_1, OP_DATA_32},
				make([]byte, 32)...)
		case 1:
			pkScript = append([]byte{OP_0, OP_DATA_20},
				make([]byte, 20)...)
		default:
			pkScript = []byte{OP_TRUE, OP_DATA_1, 0x00}
		}
		rng.Read(pkScript[2:])
		fetcher.AddPrevOut(op, &wire.TxOut{
			Value: rng.Int63n(1e8), PkScript: pkScript,
		})
	}
	tx.AddTxOut(&wire.TxOut{Value: 1, PkScript: []byte{OP_TRUE}})
	return tx, fetcher
}

// TestNewTxSigHashesUnchanged checks the slice-based midstate computation
// against the former lazily-fetching one on random transactions.
func TestNewTxSigHashesUnchanged(t *testing.T) {
	t.Parallel()

	rng := rand.New(rand.NewSource(10))
	for i := 0; i < 3000; i++ {
		tx, fetcher := randomPrevOutTx(rng)
		want := oldNewTxSigHashes(tx, fetcher)
		if got := NewTxSigHashes(tx, fetcher); *got != *want {
			t.Fatalf("NewTxSigHashes mismatch")
		}
		if got := newTxSigHashes(tx, fetchPrevOuts(tx, fetcher)); *got != *want {
			t.Fatalf("newTxSigHashes mismatch")
		}
	}
}

// TestEngineResolvesPrevOutsOnce checks that NewEngine resolves exactly the
// previous outputs the engine can read, and that executing never calls the
// fetcher.
func TestEngineResolvesPrevOutsOnce(t *testing.T) {
	t.Parallel()

	priv, _ := btcec.NewPrivateKey()
	p2tr, err := PayToTaprootScript(ComputeTaprootKeyNoScript(priv.PubKey()))
	if err != nil {
		t.Fatal(err)
	}
	p2wpkh := append([]byte{OP_0, OP_DATA_20}, make([]byte, 20)...)
	legacy := []byte{OP_TRUE}

	for _, pkScript := range [][]byte{legacy, p2wpkh, p2tr} {
		for _, withHashCache := range []bool{false, true} {
			tx := wire.NewMsgTx(2)
			inner := NewMultiPrevOutFetcher(nil)
			for i := 0; i < 4; i++ {
				op := wire.OutPoint{Index: uint32(i)}
				tx.AddTxIn(&wire.TxIn{PreviousOutPoint: op})
				inner.AddPrevOut(op, &wire.TxOut{
					Value: 1000, PkScript: pkScript,
				})
			}
			tx.AddTxOut(&wire.TxOut{Value: 1, PkScript: legacy})
			const idx = 2
			if !bytes.Equal(pkScript, legacy) {
				tx.TxIn[idx].Witness = wire.TxWitness{
					make([]byte, 64),
				}
			}

			var hashCache *TxSigHashes
			if withHashCache {
				hashCache = NewTxSigHashes(tx, inner)
			}
			fetcher := &countingFetcher{
				inner: inner, calls: map[wire.OutPoint]int{},
			}
			vm, err := NewEngine(pkScript, tx, idx,
				StandardVerifyFlags, nil, hashCache, 1000,
				fetcher)
			if err != nil {
				t.Fatal(err)
			}

			var want int
			switch {
			case bytes.Equal(pkScript, legacy):
				want = 0
			case withHashCache:
				want = 1
			default:
				want = len(tx.TxIn)
			}
			if fetcher.total != want {
				t.Fatalf("script %x hashCache %v: %d fetches, "+
					"want %d", pkScript, withHashCache,
					fetcher.total, want)
			}
			if want == 1 && fetcher.calls[tx.TxIn[idx].PreviousOutPoint] != 1 {
				t.Fatalf("did not fetch the spent output")
			}
			for i, p := range vm.prevOuts {
				resolved := want == len(tx.TxIn) || i == idx
				if (p != nil) != resolved {
					t.Fatalf("prevOuts[%d] resolved=%v", i,
						p != nil)
				}
			}

			// The taproot spend with a dummy signature fails
			// (and without a hashCache would dereference nil
			// midstate, as before); only run what the old engine
			// could run.
			if !bytes.Equal(pkScript, p2tr) || withHashCache {
				before := fetcher.total
				_ = vm.Execute()
				if fetcher.total != before {
					t.Fatalf("Execute called the fetcher")
				}
			}
		}
	}

	// A taproot key spend signed with SIGHASH_ANYONECANPAY reads the
	// resolved spent output and verifies.
	tx := wire.NewMsgTx(2)
	inner := NewMultiPrevOutFetcher(nil)
	for i := 0; i < 3; i++ {
		op := wire.OutPoint{Index: uint32(i)}
		tx.AddTxIn(&wire.TxIn{PreviousOutPoint: op})
		inner.AddPrevOut(op, &wire.TxOut{Value: 5000, PkScript: p2tr})
	}
	tx.AddTxOut(&wire.TxOut{Value: 1, PkScript: legacy})
	hashCache := NewTxSigHashes(tx, inner)
	hType := SigHashAll | SigHashAnyOneCanPay
	sigHash, err := CalcTaprootSignatureHash(hashCache, hType, tx, 1, inner)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := schnorr.Sign(TweakTaprootPrivKey(*priv, nil), sigHash)
	if err != nil {
		t.Fatal(err)
	}
	tx.TxIn[1].Witness = wire.TxWitness{append(sig.Serialize(), byte(hType))}
	fetcher := &countingFetcher{inner: inner, calls: map[wire.OutPoint]int{}}
	vm, err := NewEngine(p2tr, tx, 1, StandardVerifyFlags, nil, hashCache,
		5000, fetcher)
	if err != nil {
		t.Fatal(err)
	}
	if err := vm.Execute(); err != nil {
		t.Fatalf("anyonecanpay key spend: %v", err)
	}
	if fetcher.total != 1 {
		t.Fatalf("%d fetches, want 1", fetcher.total)
	}
}
