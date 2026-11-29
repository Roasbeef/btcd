// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package txscript

import (
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/wire/v2"
)

// TestSigVerifierKinds checks that each constructor selects the verifier kind
// that corresponds to the former concrete verifier type it built, under the
// same conditions, and that the zero verifier panics like the former nil
// interface did.
func TestSigVerifierKinds(t *testing.T) {
	t.Parallel()

	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	var digest [32]byte
	ecdsaSig := append(ecdsa.Sign(priv, digest[:]).Serialize(),
		byte(SigHashAll))
	ecdsaKey := priv.PubKey().SerializeCompressed()
	schnorrSig, err := schnorr.Sign(priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	xOnlyKey := schnorr.SerializePubKey(priv.PubKey())

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{})
	tx.AddTxOut(&wire.TxOut{})
	newVM := func(flags ScriptFlags, tapscript bool) *Engine {
		vm := &Engine{
			flags:   flags,
			tx:      *tx,
			scripts: [][]byte{{OP_CHECKSIG}},
		}
		if tapscript {
			vm.taprootCtx = newTaprootExecutionCtx(0)
		}
		return vm
	}

	v, err := newBaseSigVerifier(ecdsaKey, ecdsaSig, newVM(0, false))
	if err != nil || v.kind != sigVerifierBase {
		t.Fatalf("base: kind %v err %v", v.kind, err)
	}
	v, err = newBaseSegwitSigVerifier(ecdsaKey, ecdsaSig, newVM(0, false))
	if err != nil || v.kind != sigVerifierSegwitV0 {
		t.Fatalf("segwit v0: kind %v err %v", v.kind, err)
	}
	v, err = newBaseTapscriptSigVerifier(xOnlyKey, schnorrSig.Serialize(),
		newVM(0, true))
	if err != nil || v.kind != sigVerifierTapscript {
		t.Fatalf("tapscript: kind %v err %v", v.kind, err)
	}

	// Unknown public key types: the constructor selects the unknown-key
	// verifier, which is valid; the key-type policy is applied by
	// checkTapscriptPubKeyEncoding before the constructor is called.
	for _, l := range []int{1, 31, 33, 65} {
		key := make([]byte, l)
		v, err = newBaseTapscriptSigVerifier(key,
			schnorrSig.Serialize(), newVM(0, true))
		if err != nil || v.kind != sigVerifierTapscriptUnknownKey {
			t.Fatalf("unknown key len %d: kind %v err %v", l,
				v.kind, err)
		}
		if r := v.Verify(); !r.sigValid {
			t.Fatalf("unknown key len %d: result %+v", l, r)
		}
		if err := newVM(0, true).checkTapscriptPubKeyEncoding(key); err != nil {
			t.Fatalf("unknown key len %d without policy: err %v", l,
				err)
		}
		err = newVM(
			ScriptVerifyDiscourageUpgradeablePubkeyType, true,
		).checkTapscriptPubKeyEncoding(key)
		if !IsErrorCode(err, ErrDiscourageUpgradeablePubKeyType) {
			t.Fatalf("unknown key len %d with policy: err %v", l,
				err)
		}
	}

	// An empty key fails the key-type check immediately.
	err = newVM(0, true).checkTapscriptPubKeyEncoding(nil)
	if !IsErrorCode(err, ErrTaprootPubkeyIsEmpty) {
		t.Fatalf("empty key: err %v", err)
	}

	// Parse failures are reported as non-script errors by every
	// constructor, exactly as before.
	badKey := make([]byte, 33)
	badKey[0] = 0x02
	if _, err := newBaseSigVerifier(badKey, ecdsaSig, newVM(0, false)); err == nil {
		t.Fatalf("base: bad key accepted")
	} else if _, ok := err.(Error); ok {
		t.Fatalf("base: bad key gave script error %v", err)
	}

	defer func() {
		if recover() == nil {
			t.Fatalf("zero verifier did not panic")
		}
	}()
	var zero sigVerifier
	zero.Verify()
}
