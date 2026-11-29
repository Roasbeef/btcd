// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package txscript

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// oldRemoveOpcodeByData and oldRemoveOpcodeCanonical are verbatim copies of
// removeOpcodeByData and its helper as they were before signature opcode
// validation was aligned with Bitcoin Core (btcd v0.26.0): only pushes that
// isCanonicalPush accepts were removed, and an empty signature removed
// nothing.

func oldRemoveOpcodeByData(script []byte, dataToRemove []byte) ([]byte, bool) {
	// Avoid work when possible.
	if len(script) == 0 || len(dataToRemove) == 0 {
		return script, false
	}

	// Parse through the script looking for a canonical data push that contains
	// the data to remove.
	const scriptVersion = 0
	var result []byte
	var prevOffset int32
	var match bool
	tokenizer := MakeScriptTokenizer(scriptVersion, script)
	for tokenizer.Next() {
		var found bool
		result, prevOffset, found = oldRemoveOpcodeCanonical(
			&tokenizer, script, dataToRemove, prevOffset, result,
		)
		if found {
			match = true
		}
	}
	if result == nil {
		result = script
	}
	return result, match
}

func oldRemoveOpcodeCanonical(t *ScriptTokenizer, script, dataToRemove []byte,
	prevOffset int32, result []byte) ([]byte, int32, bool) {

	var found bool

	// In practice, the script will basically never actually contain the
	// data since this function is only used during signature verification
	// to remove the signature itself which would require some incredibly
	// non-standard code to create.
	//
	// Thus, as an optimization, avoid allocating a new script unless there
	// is actually a match that needs to be removed.
	op, data := t.Opcode(), t.Data()
	if isCanonicalPush(op, data) && bytes.Equal(data, dataToRemove) {
		if result == nil {
			fullPushLen := t.ByteIndex() - prevOffset
			result = make([]byte, 0, int32(len(script))-fullPushLen)
			result = append(result, script[0:int(prevOffset)]...)
		}
		found = true
	} else if result != nil {
		result = append(result, script[int(prevOffset):int(t.ByteIndex())]...)
	}

	return result, t.ByteIndex(), found
}

// TestOldRemoveOpcodeByDataBehaviour records what the former signature
// removal did on the inputs where it was reported to differ from Core's
// FindAndDelete, and on two more shapes, as observed by executing it.
func TestOldRemoveOpcodeByDataBehaviour(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, script, sig, want string
		match                   bool
	}{
		// Core: "ac" (pattern 00 deletes every OP_0).  Old: unchanged.
		{"empty signature", "00ac", "", "00ac", false},
		// Core: "ac".  Old: kept, 01 05 is not a canonical push.
		{"one-byte sig 05", "0105ac", "05", "0105ac", false},
		// Core: "ac".  Old: kept (01 00 is not canonical either).
		{"one-byte sig 00", "0100ac", "00", "0100ac", false},
		// Core: "ac".  Old: removed (isCanonicalPush accepts 01 81).
		{"one-byte sig 81", "0181ac", "81", "ac", true},
		// Core: "4c".  Old: the unparsed tail is dropped.
		{"malformed tail after match", "0277884c", "7788", "", true},
		// Both remove both copies.
		{"back to back", "02778802778851", "7788", "51", true},
		// Pattern bytes only at a non-token-aligned offset (inside
		// a push's data): neither removes it.
		{"not token aligned", "0402778851", "7788", "0402778851", false},
	}
	for _, test := range tests {
		script, _ := hex.DecodeString(test.script)
		sig, _ := hex.DecodeString(test.sig)
		want, _ := hex.DecodeString(test.want)
		got, match := oldRemoveOpcodeByData(script, sig)
		if !bytes.Equal(got, want) || match != test.match {
			t.Fatalf("%s: got (%x, %v), recorded (%x, %v)", test.name,
				got, match, want, test.match)
		}
	}
}
