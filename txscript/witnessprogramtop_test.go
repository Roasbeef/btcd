// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package txscript

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/btcsuite/btcd/wire/v2"
)

// witnessProgramTopFlags are the consensus flags under which the witness
// program tests run.
const witnessProgramTopFlags = ScriptBip16 | ScriptVerifyWitness |
	ScriptVerifyTaproot

// witnessProgramScript returns the script OP_<version> <program>.
func witnessProgramScript(t *testing.T, version byte, program []byte) []byte {
	t.Helper()

	script, err := NewScriptBuilder().AddOp(version).AddData(program).
		Script()
	if err != nil {
		t.Fatalf("unable to build witness program script: %v", err)
	}
	return script
}

// executeWitnessProgramSpend creates an engine for a one-input transaction
// spending pkScript with the given signature script and witness, and returns
// the error NewEngine or Execute returns.
func executeWitnessProgramSpend(pkScript, sigScript []byte,
	witness wire.TxWitness, flags ScriptFlags) error {

	const amount = 1000
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{Index: 0},
		SignatureScript:  sigScript,
		Witness:          witness,
	})
	tx.AddTxOut(&wire.TxOut{Value: 900, PkScript: []byte{OP_TRUE}})

	fetcher := NewCannedPrevOutputFetcher(pkScript, amount)
	vm, err := NewEngine(
		pkScript, tx, 0, flags, nil, NewTxSigHashes(tx, fetcher),
		amount, fetcher,
	)
	if err != nil {
		return err
	}
	return vm.Execute()
}

// TestWitnessProgramTopChecked checks that the engine requires the script
// that leaves a witness program, the scriptPubKey of a native program or the
// redeem script of a nested one, to leave a true top stack element before it
// verifies the program, as BIP 141 does: a program whose bytes read as false
// fails with ErrEvalFalse whatever the witness, and a program whose bytes
// read as true is verified as before.
func TestWitnessProgramTopChecked(t *testing.T) {
	t.Parallel()

	zero20 := make([]byte, 20)
	zero32 := make([]byte, 32)
	negZero32 := make([]byte, 32)
	negZero32[31] = 0x80

	// A witness script whose SHA-256 is a program that reads as true.
	trueScript := []byte{OP_TRUE}
	trueHash := sha256.Sum256(trueScript)

	// A one-push signature script for a nested program.
	nested := func(redeem []byte) ([]byte, []byte) {
		pkScript, err := payToScriptHashScript(hash160(redeem))
		if err != nil {
			t.Fatalf("unable to build P2SH script: %v", err)
		}
		sigScript, err := NewScriptBuilder().AddData(redeem).Script()
		if err != nil {
			t.Fatalf("unable to build signature script: %v", err)
		}
		return pkScript, sigScript
	}
	nestedZero20PkScript, nestedZero20SigScript := nested(
		witnessProgramScript(t, OP_0, zero20),
	)
	nestedZero32PkScript, nestedZero32SigScript := nested(
		witnessProgramScript(t, OP_0, zero32),
	)
	nestedTruePkScript, nestedTrueSigScript := nested(
		witnessProgramScript(t, OP_0, trueHash[:]),
	)

	tests := []struct {
		name      string
		pkScript  []byte
		sigScript []byte
		witness   wire.TxWitness
		flags     ScriptFlags
		errCode   ErrorCode
		pass      bool
	}{{
		name:     "native v0 20-byte all-zero program",
		pkScript: witnessProgramScript(t, OP_0, zero20),
		witness: wire.TxWitness{
			bytes.Repeat([]byte{0x01}, 71),
			bytes.Repeat([]byte{0x02}, 33),
		},
		flags:   witnessProgramTopFlags,
		errCode: ErrEvalFalse,
	}, {
		name:     "native v0 32-byte all-zero program",
		pkScript: witnessProgramScript(t, OP_0, zero32),
		witness:  wire.TxWitness{trueScript},
		flags:    witnessProgramTopFlags,
		errCode:  ErrEvalFalse,
	}, {
		name:     "native v0 32-byte negative-zero program",
		pkScript: witnessProgramScript(t, OP_0, negZero32),
		witness:  wire.TxWitness{trueScript},
		flags:    witnessProgramTopFlags,
		errCode:  ErrEvalFalse,
	}, {
		name:      "nested v0 20-byte all-zero program",
		pkScript:  nestedZero20PkScript,
		sigScript: nestedZero20SigScript,
		witness: wire.TxWitness{
			bytes.Repeat([]byte{0x01}, 71),
			bytes.Repeat([]byte{0x02}, 33),
		},
		flags:   witnessProgramTopFlags,
		errCode: ErrEvalFalse,
	}, {
		name:      "nested v0 32-byte all-zero program",
		pkScript:  nestedZero32PkScript,
		sigScript: nestedZero32SigScript,
		witness:   wire.TxWitness{trueScript},
		flags:     witnessProgramTopFlags,
		errCode:   ErrEvalFalse,
	}, {
		name:     "v1 32-byte all-zero program, key path",
		pkScript: witnessProgramScript(t, OP_1, zero32),
		witness:  wire.TxWitness{bytes.Repeat([]byte{0x01}, 64)},
		flags:    witnessProgramTopFlags,
		errCode:  ErrEvalFalse,
	}, {
		name:     "v1 32-byte all-zero program, taproot off",
		pkScript: witnessProgramScript(t, OP_1, zero32),
		witness:  wire.TxWitness{bytes.Repeat([]byte{0x01}, 64)},
		flags:    ScriptBip16 | ScriptVerifyWitness,
		errCode:  ErrEvalFalse,
	}, {
		name:     "v2 all-zero program",
		pkScript: witnessProgramScript(t, OP_2, zero20),
		witness:  wire.TxWitness{trueScript},
		flags:    witnessProgramTopFlags,
		errCode:  ErrEvalFalse,
	}, {
		name:     "native v0 32-byte true program",
		pkScript: witnessProgramScript(t, OP_0, trueHash[:]),
		witness:  wire.TxWitness{trueScript},
		flags:    witnessProgramTopFlags,
		pass:     true,
	}, {
		name:      "nested v0 32-byte true program",
		pkScript:  nestedTruePkScript,
		sigScript: nestedTrueSigScript,
		witness:   wire.TxWitness{trueScript},
		flags:     witnessProgramTopFlags,
		pass:      true,
	}, {
		name:     "v1 32-byte true program, taproot off",
		pkScript: witnessProgramScript(t, OP_1, trueHash[:]),
		witness:  wire.TxWitness{bytes.Repeat([]byte{0x01}, 64)},
		flags:    ScriptBip16 | ScriptVerifyWitness,
		pass:     true,
	}, {
		name:     "v2 true program",
		pkScript: witnessProgramScript(t, OP_2, trueHash[:20]),
		witness:  wire.TxWitness{trueScript},
		flags:    witnessProgramTopFlags,
		pass:     true,
	}}

	for _, test := range tests {
		err := executeWitnessProgramSpend(
			test.pkScript, test.sigScript, test.witness, test.flags,
		)
		if test.pass {
			if err != nil {
				t.Errorf("%s: unexpected error: %v", test.name, err)
			}
			continue
		}
		if !IsErrorCode(err, test.errCode) {
			t.Errorf("%s: got error %v, want %v", test.name, err,
				test.errCode)
		}
	}
}
