// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package txscript

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/btcsuite/btcd/wire/v2"
)

// runScriptPair executes scriptSig/scriptPubKey with the given flags and
// returns the resulting error.
func runScriptPair(t *testing.T, sigScript, pkScript []byte,
	witness wire.TxWitness, flags ScriptFlags) error {

	t.Helper()
	tx := createSpendingTx(witness, sigScript, pkScript, 0)
	vm, err := NewEngine(pkScript, tx, 0, flags, nil, nil, 0,
		NewCannedPrevOutputFetcher(pkScript, 0))
	if err != nil {
		return err
	}
	return vm.Execute()
}

// TestStaticErrorDescriptions checks that spend errors carry the expected
// ErrorCode with a description that does not depend on runtime values: pairs
// of spends that fail the same check with different sizes, counts or values
// must produce identical errors.  Where a description quotes a consensus
// constant it must equal the value the constant formats to.
func TestStaticErrorDescriptions(t *testing.T) {
	t.Parallel()

	push := func(n int) []byte {
		b, err := NewScriptBuilder().AddFullData(
			bytes.Repeat([]byte{0x01}, n),
		).Script()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	repeat := func(op byte, n int) []byte {
		return bytes.Repeat([]byte{op}, n)
	}
	cat := func(parts ...[]byte) []byte {
		return bytes.Join(parts, nil)
	}

	type spend struct {
		sig, pk []byte
		witness wire.TxWitness
		flags   ScriptFlags
	}
	pairs := []struct {
		name string
		code ErrorCode
		desc string
		a, b spend
	}{{
		name: "element too big",
		code: ErrElementTooBig,
		desc: fmt.Sprintf("element size exceeds max allowed size %d",
			MaxScriptElementSize),
		a: spend{pk: cat(push(521), []byte{OP_DROP, OP_1})},
		b: spend{pk: cat(push(700), []byte{OP_DROP, OP_1})},
	}, {
		name: "too many ops",
		code: ErrTooManyOperations,
		desc: fmt.Sprintf("exceeded max operation limit of %d",
			MaxOpsPerScript),
		a: spend{pk: cat(repeat(OP_NOP, 202), []byte{OP_1})},
		b: spend{pk: cat(repeat(OP_NOP, 300), []byte{OP_1})},
	}, {
		name: "stack overflow",
		code: ErrStackOverflow,
		desc: fmt.Sprintf("combined stack size > max allowed %d",
			MaxStackSize),
		a: spend{pk: repeat(OP_1, 1001)},
		b: spend{pk: cat([]byte{OP_1, OP_TOALTSTACK}, repeat(OP_1, 1003))},
	}, {
		name: "invalid stack operation",
		code: ErrInvalidStackOperation,
		desc: "index is invalid for stack size",
		a:    spend{pk: []byte{OP_1, OP_2, OP_PICK}},
		b:    spend{pk: []byte{OP_1, OP_1, OP_1, OP_9, OP_PICK}},
	}, {
		name: "minimal data",
		code: ErrMinimalData,
		desc: "data push of at most 75 bytes encoded with opcode " +
			"OP_PUSHDATA1 instead of OP_DATA_<length>",
		a: spend{pk: cat([]byte{OP_PUSHDATA1, 2, 1, 1}, []byte{OP_DROP, OP_1}),
			flags: ScriptVerifyMinimalData},
		b: spend{pk: cat([]byte{OP_PUSHDATA1, 9}, repeat(1, 9), []byte{OP_DROP, OP_1}),
			flags: ScriptVerifyMinimalData},
	}, {
		name: "number too big",
		code: ErrNumberTooBig,
		desc: "numeric value exceeds the max allowed encoding length",
		a:    spend{pk: cat(push(5), []byte{OP_1ADD})},
		b:    spend{pk: cat(push(9), []byte{OP_1ADD})},
	}, {
		name: "multisig pubkey count",
		code: ErrInvalidPubKeyCount,
		desc: fmt.Sprintf("too many pubkeys: > %d", MaxPubKeysPerMultiSig),
		a: spend{pk: cat([]byte{OP_0, OP_0}, push(1)[:0],
			[]byte{OP_DATA_1, 21, OP_CHECKMULTISIG})},
		b: spend{pk: cat([]byte{OP_0, OP_0},
			[]byte{OP_DATA_1, 40, OP_CHECKMULTISIG})},
	}, {
		name: "malformed push",
		code: ErrMalformedPush,
		desc: "opcode OP_DATA_10 requires more bytes than the script " +
			"has remaining",
		a: spend{pk: []byte{OP_1, OP_DATA_10, 1}},
		b: spend{pk: []byte{OP_1, OP_DATA_10, 1, 2, 3}},
	}}

	for _, p := range pairs {
		errA := runScriptPair(t, p.a.sig, p.a.pk, p.a.witness, p.a.flags)
		errB := runScriptPair(t, p.b.sig, p.b.pk, p.b.witness, p.b.flags)
		for _, err := range []error{errA, errB} {
			serr, ok := err.(Error)
			if !ok || serr.ErrorCode != p.code {
				t.Fatalf("%s: got %v, want code %v", p.name, err,
					p.code)
			}
			if serr.Description != p.desc {
				t.Fatalf("%s: description %q, want %q", p.name,
					serr.Description, p.desc)
			}
		}
		if errA != errB {
			t.Fatalf("%s: errors differ: %#v vs %#v", p.name, errA,
				errB)
		}
	}

	if errStrMaxOps != fmt.Sprintf("exceeded max operation limit of %d",
		MaxOpsPerScript) {

		t.Fatalf("errStrMaxOps out of date")
	}

	// Control block size errors quote the size constants.
	_, err := parseControlBlockFields(make([]byte, 10))
	if err.(Error).Description != fmt.Sprintf("min size is %d bytes, "+
		"control block is smaller", ControlBlockBaseSize) {

		t.Fatalf("min control block description: %v", err)
	}
	_, err = parseControlBlockFields(make([]byte, ControlBlockMaxSize+32))
	if err.(Error).Description != fmt.Sprintf("max size is %d, control "+
		"block is larger", ControlBlockMaxSize) {

		t.Fatalf("max control block description: %v", err)
	}

	// Script size errors quote MaxScriptSize.
	big := make([]byte, MaxScriptSize+1)
	tx := createSpendingTx(nil, nil, big, 0)
	_, err = NewEngine(big, tx, 0, 0, nil, nil, 0, nil)
	if !IsErrorCode(err, ErrScriptTooBig) || err.(Error).Description !=
		fmt.Sprintf("script size is larger than max allowed size %d",
			MaxScriptSize) {

		t.Fatalf("script size description: %v", err)
	}

	// The non-script sighash errors are static values.
	tx = wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{})
	if _, err := calcTaprootSignatureHashRaw(&TxSigHashes{}, 0x04, tx, 0,
		nil); err != errInvalidTaprootSigHashType {

		t.Fatalf("taproot sighash type error: %v", err)
	}
	if _, err := calcTaprootSignatureHashRaw(&TxSigHashes{}, SigHashAll,
		tx, 1, nil); err != errSigHashInputIndex {

		t.Fatalf("taproot sighash index error: %v", err)
	}
}
