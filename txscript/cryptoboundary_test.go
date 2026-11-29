// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package txscript

import (
	"bytes"
	"fmt"
	"math/rand"
	"reflect"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2/internal/scriptcrypto"
	"github.com/btcsuite/btcd/wire/v2"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// oldParseControlBlock is ParseControlBlock as it was before it was built on
// parseControlBlockFields.
func oldParseControlBlock(ctrlBlock []byte) (*ControlBlock, error) {
	switch {
	case len(ctrlBlock) < ControlBlockBaseSize:
		str := fmt.Sprintf("min size is %v bytes, control block "+
			"is %v bytes", ControlBlockBaseSize, len(ctrlBlock))
		return nil, scriptError(ErrControlBlockTooSmall, str)
	case len(ctrlBlock) > ControlBlockMaxSize:
		str := fmt.Sprintf("max size is %v, control block is %v bytes",
			ControlBlockMaxSize, len(ctrlBlock))
		return nil, scriptError(ErrControlBlockTooLarge, str)
	case (len(ctrlBlock)-ControlBlockBaseSize)%ControlBlockNodeSize != 0:
		str := fmt.Sprintf("control block proof is not a multiple "+
			"of 32: %v", len(ctrlBlock)-ControlBlockBaseSize)
		return nil, scriptError(ErrControlBlockInvalidLength, str)
	}
	leafVersion := TapscriptLeafVersion(ctrlBlock[0] & TaprootLeafMask)
	var yIsOdd bool
	if ctrlBlock[0]&0x01 == 0x01 {
		yIsOdd = true
	}
	rawKey := ctrlBlock[1:33]
	pubKey, err := schnorr.ParsePubKey(rawKey)
	if err != nil {
		return nil, err
	}
	return &ControlBlock{
		InternalKey:     pubKey,
		OutputKeyYIsOdd: yIsOdd,
		LeafVersion:     leafVersion,
		InclusionProof:  ctrlBlock[33:],
	}, nil
}

// oldTapLeafHash and oldTapBranchHash are the former TapLeaf.TapHash and
// tapBranchHash bodies.
func oldTapLeafHash(t TapLeaf) chainhash.Hash {
	var leafEncoding bytes.Buffer
	_ = leafEncoding.WriteByte(byte(t.LeafVersion))
	_ = wire.WriteVarBytes(&leafEncoding, 0, t.Script)
	return *chainhash.TaggedHash(chainhash.TagTapLeaf, leafEncoding.Bytes())
}

func oldTapBranchHash(l, r []byte) chainhash.Hash {
	if bytes.Compare(l[:], r[:]) > 0 {
		l, r = r, l
	}
	return *chainhash.TaggedHash(chainhash.TagTapBranch, l[:], r[:])
}

// sameError reports whether two errors are the same outcome: both nil, both
// script errors with the same ErrorCode (descriptions are static text since
// the error description change and are not compared), or equal non-script
// error values.
func sameError(a, b error) bool {
	ea, okA := a.(Error)
	eb, okB := b.(Error)
	if okA || okB {
		return okA && okB && ea.ErrorCode == eb.ErrorCode
	}
	return reflect.DeepEqual(a, b)
}

// TestTaprootOutputKeyMatchesCompute checks scriptcrypto.TaprootOutputKey
// against ComputeTaprootOutputKey (x coordinate and y parity) for random
// internal keys and script roots.
func TestTaprootOutputKeyMatchesCompute(t *testing.T) {
	t.Parallel()

	rng := rand.New(rand.NewSource(6))
	for i := 0; i < 2000; i++ {
		priv, _ := btcec.NewPrivateKey()
		var root []byte
		switch i % 3 {
		case 1:
			root = make([]byte, 32)
			rng.Read(root)
		case 2:
			root = make([]byte, rng.Intn(70))
			rng.Read(root)
		}
		want := ComputeTaprootOutputKey(priv.PubKey(), root)
		x := schnorr.SerializePubKey(priv.PubKey())
		got, odd, err := scriptcrypto.TaprootOutputKey(x, root)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got[:], schnorr.SerializePubKey(want)) {
			t.Fatalf("output key mismatch")
		}
		wantOdd := want.SerializeCompressed()[0] ==
			secp.PubKeyFormatCompressedOdd
		if odd != wantOdd {
			t.Fatalf("parity mismatch")
		}
	}

	// Invalid internal keys are reported with the parser's error.
	bad := bytes.Repeat([]byte{0xff}, 32)
	_, _, err := scriptcrypto.TaprootOutputKey(bad, nil)
	_, wantErr := schnorr.ParsePubKey(bad)
	if err == nil || !reflect.DeepEqual(err, wantErr) {
		t.Fatalf("bad key: err %v, want %v", err, wantErr)
	}
}

// TestControlBlockParsingUnchanged compares ParseControlBlock and
// parseControlBlockFields with the former parser on valid, mis-sized and
// invalid-key control blocks.
func TestControlBlockParsingUnchanged(t *testing.T) {
	t.Parallel()

	rng := rand.New(rand.NewSource(7))
	for i := 0; i < 5000; i++ {
		var l int
		switch rng.Intn(4) {
		case 0:
			l = rng.Intn(ControlBlockBaseSize + 1)
		case 1:
			l = ControlBlockBaseSize + 32*rng.Intn(130)
		case 2:
			l = ControlBlockBaseSize + rng.Intn(200)
		default:
			l = ControlBlockMaxSize + rng.Intn(64)
		}
		cb := make([]byte, l)
		rng.Read(cb)
		if l >= 33 && rng.Intn(2) == 0 {
			priv, _ := btcec.NewPrivateKey()
			copy(cb[1:33], schnorr.SerializePubKey(priv.PubKey()))
		}

		want, wantErr := oldParseControlBlock(cb)
		got, gotErr := ParseControlBlock(cb)
		if !sameError(gotErr, wantErr) {
			t.Fatalf("len %d: err %v, want %v", l, gotErr, wantErr)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("len %d: control block mismatch", l)
		}
		fields, fieldsErr := parseControlBlockFields(cb)
		if !sameError(fieldsErr, wantErr) {
			t.Fatalf("len %d: fields err %v, want %v", l, fieldsErr,
				wantErr)
		}
		if wantErr == nil {
			if !bytes.Equal(fields.internalKey,
				schnorr.SerializePubKey(want.InternalKey)) ||
				fields.outputKeyYIsOdd != want.OutputKeyYIsOdd ||
				fields.leafVersion != want.LeafVersion ||
				!bytes.Equal(fields.inclusionProof,
					want.InclusionProof) {

				t.Fatalf("len %d: fields mismatch", l)
			}
		}
	}
}

// TestLeafCommitmentUnchanged checks that the byte-level commitment check the
// engine uses returns exactly the error of the exported
// VerifyTaprootLeafCommitment for valid and corrupted openings.
func TestLeafCommitmentUnchanged(t *testing.T) {
	t.Parallel()

	rng := rand.New(rand.NewSource(8))
	for i := 0; i < 500; i++ {
		priv, _ := btcec.NewPrivateKey()
		var leaves []TapLeaf
		for j := 0; j < 1+rng.Intn(6); j++ {
			script := make([]byte, rng.Intn(40))
			rng.Read(script)
			leaves = append(leaves, NewBaseTapLeaf(script))
		}
		tree := AssembleTaprootScriptTree(leaves...)
		k := rng.Intn(len(leaves))
		ctrl := tree.LeafMerkleProofs[k].ToControlBlock(priv.PubKey())
		root := tree.RootNode.TapHash()
		program := schnorr.SerializePubKey(
			ComputeTaprootOutputKey(priv.PubKey(), root[:]),
		)
		script := leaves[k].Script

		switch rng.Intn(5) {
		case 1:
			program = append([]byte(nil), program...)
			program[rng.Intn(32)] ^= 1
		case 2:
			ctrl.OutputKeyYIsOdd = !ctrl.OutputKeyYIsOdd
		case 3:
			script = append(append([]byte(nil), script...), 0x51)
		case 4:
			ctrl.LeafVersion ^= 0x02
		}

		raw, err := ctrl.ToBytes()
		if err != nil {
			t.Fatal(err)
		}
		fields, err := parseControlBlockFields(raw)
		if err != nil {
			t.Fatal(err)
		}
		wantErr := VerifyTaprootLeafCommitment(&ctrl, program, script)
		gotErr := verifyTaprootLeafCommitmentFields(&fields, program,
			script)
		if !sameError(gotErr, wantErr) {
			t.Fatalf("err %v, want %v", gotErr, wantErr)
		}
	}
}

// TestTapHashesUnchanged checks the tapleaf/tapbranch hashes against their
// former definitions.
func TestTapHashesUnchanged(t *testing.T) {
	t.Parallel()

	rng := rand.New(rand.NewSource(9))
	for i := 0; i < 5000; i++ {
		script := make([]byte, rng.Intn(600))
		rng.Read(script)
		leaf := NewTapLeaf(TapscriptLeafVersion(rng.Intn(256)), script)
		if leaf.TapHash() != oldTapLeafHash(leaf) ||
			tapLeafHash(leaf.LeafVersion, script) != oldTapLeafHash(leaf) {

			t.Fatalf("tapleaf hash mismatch")
		}
		var l, r [32]byte
		rng.Read(l[:])
		rng.Read(r[:])
		if i%7 == 0 {
			r = l
		}
		if tapBranchHash(l[:], r[:]) != oldTapBranchHash(l[:], r[:]) {
			t.Fatalf("tapbranch hash mismatch")
		}
	}
}

// TestIsCompressedPubKeyUnchanged checks isCompressedPubKey against
// btcec.IsCompressedPubKey for every length up to 66 and every prefix byte.
func TestIsCompressedPubKeyUnchanged(t *testing.T) {
	t.Parallel()

	for l := 0; l <= 66; l++ {
		for b := 0; b < 256; b++ {
			pk := make([]byte, l)
			if l > 0 {
				pk[0] = byte(b)
			}
			if isCompressedPubKey(pk) != btcec.IsCompressedPubKey(pk) {
				t.Fatalf("len %d prefix %02x", l, b)
			}
		}
	}
}
