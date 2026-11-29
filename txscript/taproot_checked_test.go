// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package txscript

import (
	"bytes"
	"math/big"
	"math/rand"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chainhash/v2"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// oldComputeTaprootOutputKey and oldTweakTaprootPrivKey are the former
// bodies, which reduced the tweak mod n and had no infinity check.
func oldComputeTaprootOutputKey(pubKey *btcec.PublicKey,
	scriptRoot []byte) *btcec.PublicKey {

	internalKey, _ := schnorr.ParsePubKey(schnorr.SerializePubKey(pubKey))
	tapTweakHash := chainhash.TaggedHash(
		chainhash.TagTapTweak, schnorr.SerializePubKey(internalKey),
		scriptRoot,
	)
	var tweakScalar btcec.ModNScalar
	tweakScalar.SetBytes((*[32]byte)(tapTweakHash))
	var internalPoint btcec.JacobianPoint
	internalKey.AsJacobian(&internalPoint)
	var tPoint, taprootKey btcec.JacobianPoint
	btcec.ScalarBaseMultNonConst(&tweakScalar, &tPoint)
	btcec.AddNonConst(&internalPoint, &tPoint, &taprootKey)
	taprootKey.ToAffine()
	return btcec.NewPublicKey(&taprootKey.X, &taprootKey.Y)
}

func oldTweakTaprootPrivKey(privKey btcec.PrivateKey,
	scriptRoot []byte) *btcec.PrivateKey {

	privKeyScalar := privKey.Key
	pubKeyBytes := privKey.PubKey().SerializeCompressed()
	if pubKeyBytes[0] == secp.PubKeyFormatCompressedOdd {
		privKeyScalar.Negate()
	}
	tapTweakHash := chainhash.TaggedHash(
		chainhash.TagTapTweak, pubKeyBytes[1:], scriptRoot,
	)
	var tweakScalar btcec.ModNScalar
	tweakScalar.SetBytes((*[32]byte)(tapTweakHash))
	privTweak := privKeyScalar.Add(&tweakScalar)
	return btcec.PrivKeyFromScalar(privTweak)
}

// TestCheckedTaprootHelpersMatchOld checks that on real (in-range,
// non-degenerate) tweaks the checked helpers and the deprecated wrappers give
// exactly the keys and control blocks the former code did, and that the
// private and public tweaks agree.
func TestCheckedTaprootHelpersMatchOld(t *testing.T) {
	t.Parallel()

	rng := rand.New(rand.NewSource(20))
	for i := 0; i < 500; i++ {
		priv, _ := btcec.NewPrivateKey()
		var root []byte
		if i%2 == 1 {
			root = make([]byte, 32)
			rng.Read(root)
		}
		want := oldComputeTaprootOutputKey(priv.PubKey(), root)
		got, err := ComputeTaprootOutputKeyChecked(priv.PubKey(), root)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.SerializeCompressed(), want.SerializeCompressed()) ||
			!bytes.Equal(ComputeTaprootOutputKey(priv.PubKey(), root).
				SerializeCompressed(), want.SerializeCompressed()) {

			t.Fatalf("output key mismatch")
		}
		if root == nil {
			nk, err := ComputeTaprootKeyNoScriptChecked(priv.PubKey())
			if err != nil || !nk.IsEqual(oldComputeTaprootOutputKey(
				priv.PubKey(), []byte{})) ||
				!ComputeTaprootKeyNoScript(priv.PubKey()).IsEqual(nk) {

				t.Fatalf("no-script key mismatch")
			}
		}

		wantPriv := oldTweakTaprootPrivKey(*priv, root)
		gotPriv, err := TweakTaprootPrivKeyChecked(*priv, root)
		if err != nil || !bytes.Equal(gotPriv.Serialize(), wantPriv.Serialize()) ||
			!bytes.Equal(TweakTaprootPrivKey(*priv, root).Serialize(),
				wantPriv.Serialize()) {

			t.Fatalf("private tweak mismatch")
		}
		if !bytes.Equal(schnorr.SerializePubKey(gotPriv.PubKey()),
			schnorr.SerializePubKey(got)) {

			t.Fatalf("private and public tweaks disagree")
		}

		leaf := NewBaseTapLeaf([]byte{OP_TRUE, byte(i)})
		tree := AssembleTaprootScriptTree(leaf, NewBaseTapLeaf([]byte{OP_2}))
		proof := tree.LeafMerkleProofs[0]
		cb, err := proof.ToControlBlockChecked(priv.PubKey())
		if err != nil {
			t.Fatal(err)
		}
		treeRoot := tree.RootNode.TapHash()
		oldKey := oldComputeTaprootOutputKey(priv.PubKey(), treeRoot[:])
		wantOdd := oldKey.SerializeCompressed()[0] == secp.PubKeyFormatCompressedOdd
		if cb.OutputKeyYIsOdd != wantOdd || !cb.InternalKey.IsEqual(priv.PubKey()) ||
			proof.ToControlBlock(priv.PubKey()).OutputKeyYIsOdd != wantOdd {

			t.Fatalf("control block mismatch")
		}
		if err := VerifyTaprootLeafCommitment(&cb,
			schnorr.SerializePubKey(oldKey), leaf.Script); err != nil {

			t.Fatalf("valid commitment rejected: %v", err)
		}
	}
}

// TestTweakPrivKeyScalarChecks checks the private-key tweak's range and
// zero checks on chosen tweak values: t = n, n+1, 2^256-1 are out of range,
// t = n - d makes the key zero (the tweaked public key infinity), and
// t = n - d +/- 1 give +/-1.
func TestTweakPrivKeyScalarChecks(t *testing.T) {
	t.Parallel()

	n := btcec.S256().N
	one := big.NewInt(1)
	enc := func(v *big.Int) (b [32]byte) {
		v.FillBytes(b[:])
		return b
	}
	max := new(big.Int).Sub(new(big.Int).Lsh(one, 256), one)
	for i := 0; i < 50; i++ {
		priv, _ := btcec.NewPrivateKey()
		d := priv.Key
		db := d.Bytes()
		dv := new(big.Int).SetBytes(db[:])

		for _, v := range []*big.Int{new(big.Int).Set(n),
			new(big.Int).Add(n, one), max} {

			if _, err := tweakPrivKeyScalar(d, enc(v)); err !=
				ErrTaprootTweakOutOfRange {

				t.Fatalf("t = %x: err %v", enc(v), err)
			}
		}

		tz := new(big.Int).Sub(n, dv)
		if _, err := tweakPrivKeyScalar(d, enc(tz)); err !=
			ErrTaprootTweakInfinity {

			t.Fatalf("t = n - d: err %v", err)
		}
		for _, delta := range []int64{-1, 1} {
			tv := new(big.Int).Add(tz, big.NewInt(delta))
			if tv.Sign() <= 0 || tv.Cmp(n) >= 0 {
				continue
			}
			k, err := tweakPrivKeyScalar(d, enc(tv))
			if err != nil {
				t.Fatalf("t = n - d %+d: %v", delta, err)
			}
			want := new(big.Int).Mod(big.NewInt(delta), n)
			kb := k.Key.Bytes()
			if new(big.Int).SetBytes(kb[:]).Cmp(want) != 0 {
				t.Fatalf("t = n - d %+d: key %x", delta, kb)
			}
		}
	}
}
