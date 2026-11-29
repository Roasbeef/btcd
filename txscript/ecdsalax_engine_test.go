// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package txscript

import (
	"bytes"
	"math/rand"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/txscript/v2/internal/scriptcrypto"
	"github.com/btcsuite/btcd/wire/v2"
)

// TestStrictDERPathUnchanged checks that behind the engine's strict encoding
// check the single lax parser accepts exactly what btcec's strict DER parser
// (the former DERSIG-path parser) accepted, for structured random signatures.
func TestStrictDERPathUnchanged(t *testing.T) {
	t.Parallel()

	vm := &Engine{flags: ScriptVerifyDERSignatures}
	rng := rand.New(rand.NewSource(19))
	checked := 0
	for i := 0; i < 300000; i++ {
		r := make([]byte, 1+rng.Intn(34))
		s := make([]byte, 1+rng.Intn(34))
		rng.Read(r)
		rng.Read(s)
		for _, v := range [][]byte{r, s} {
			switch rng.Intn(4) {
			case 0:
				v[0] &= 0x7f
			case 1:
				v[0] = 0
			case 2:
				for j := range v {
					v[j] = 0xff
				}
				v[0] = 0
			}
		}
		sig := []byte{0x30, byte(4 + len(r) + len(s)), 0x02, byte(len(r))}
		sig = append(sig, r...)
		sig = append(sig, 0x02, byte(len(s)))
		sig = append(sig, s...)
		if vm.checkSignatureEncoding(sig) != nil {
			continue
		}
		checked++
		_, err := ecdsa.ParseDERSignature(sig)
		if (err == nil) != scriptcrypto.ECDSASignatureParses(sig) {
			t.Fatalf("%x: DER parser err %v, lax path disagrees",
				sig, err)
		}
	}
	if checked < 10000 {
		t.Fatalf("only %d strict-DER signatures checked", checked)
	}
}

// TestPreBIP66LaxSignatures runs P2PKH spends whose signature is a lax-only
// re-encoding of a valid signature: without DERSIG they now verify (as in
// Bitcoin Core), with DERSIG they fail the strict encoding check.
func TestPreBIP66LaxSignatures(t *testing.T) {
	t.Parallel()

	priv, _ := btcec.NewPrivateKey()
	pk := priv.PubKey().SerializeCompressed()
	pkScript, _ := NewScriptBuilder().AddData(pk).AddOp(OP_CHECKSIG).Script()

	tx := wire.NewMsgTx(1)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Index: 1}})
	tx.AddTxOut(&wire.TxOut{Value: 1, PkScript: []byte{OP_TRUE}})
	hash := calcSignatureHash(pkScript, SigHashAll, tx, 0)
	sig := ecdsa.Sign(priv, hash)
	r, s := sig.R(), sig.S()
	rb, sb := r.Bytes(), s.Bytes()
	hs := s
	hs.Negate()
	high := ecdsa.NewSignature(&r, &hs).Serialize()

	strip := func(b []byte) []byte { return bytes.TrimLeft(b, "\x00") }
	ri, si := strip(rb[:]), strip(sb[:])
	body := append(append([]byte{0x02, byte(len(ri))}, ri...),
		append([]byte{0x02, byte(len(si))}, si...)...)
	encodings := map[string][]byte{
		"long-form sequence length": append([]byte{0x30, 0x81,
			byte(len(body))}, body...),
		"wrong sequence length": append([]byte{0x30, 0x00}, body...),
		"padded R": append(append([]byte{0x30, byte(len(body) + 3),
			0x02, byte(len(ri) + 3), 0, 0, 0}, ri...),
			append([]byte{0x02, byte(len(si))}, si...)...),
		"high S twin": high,
	}
	for name, enc := range encodings {
		full := append(append([]byte(nil), enc...), byte(SigHashAll))
		sigScript, _ := NewScriptBuilder().AddData(full).Script()
		tx.TxIn[0].SignatureScript = sigScript

		for _, flags := range []ScriptFlags{0, ScriptBip16} {
			vm, err := NewEngine(pkScript, tx, 0, flags, nil, nil, 0, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := vm.Execute(); err != nil {
				t.Fatalf("%s, flags %v: %v", name, flags, err)
			}
		}
		if name == "high S twin" {
			continue
		}
		vm, _ := NewEngine(pkScript, tx, 0, ScriptVerifyDERSignatures,
			nil, nil, 0, nil)
		if err := vm.Execute(); err == nil {
			t.Fatalf("%s accepted under DERSIG", name)
		}
	}
}
