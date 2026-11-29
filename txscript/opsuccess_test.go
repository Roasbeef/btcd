// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package txscript

import "testing"

// bip342IsOpSuccess is the OP_SUCCESSx definition from BIP 342, written
// directly from the BIP's list: 80, 98, 126-129, 131-134, 137-138, 141-142,
// 149-153, 187-254.
func bip342IsOpSuccess(b int) bool {
	switch {
	case b == 80, b == 98:
		return true
	case 126 <= b && b <= 129:
		return true
	case 131 <= b && b <= 134:
		return true
	case 137 <= b && b <= 138:
		return true
	case 141 <= b && b <= 142:
		return true
	case 149 <= b && b <= 153:
		return true
	case 187 <= b && b <= 254:
		return true
	}
	return false
}

// oldSuccessOpcodes is the map-based table successOpcodes replaced.
var oldSuccessOpcodes = func() map[byte]struct{} {
	m := map[byte]struct{}{
		OP_RESERVED: {}, OP_VER: {}, OP_CAT: {}, OP_SUBSTR: {},
		OP_LEFT: {}, OP_RIGHT: {}, OP_INVERT: {}, OP_AND: {}, OP_OR: {},
		OP_XOR: {}, OP_RESERVED1: {}, OP_RESERVED2: {}, OP_2MUL: {},
		OP_2DIV: {}, OP_MUL: {}, OP_DIV: {}, OP_MOD: {}, OP_LSHIFT: {},
		OP_RSHIFT: {}, OP_SMALLINTEGER: {}, OP_PUBKEYS: {},
		OP_UNKNOWN252: {}, OP_PUBKEYHASH: {}, OP_PUBKEY: {},
	}
	for b := OP_UNKNOWN187; b <= OP_UNKNOWN249; b++ {
		m[byte(b)] = struct{}{}
	}
	return m
}()

// TestSuccessOpcodesExhaustive checks all 256 opcode bytes: the static table,
// the old map, the BIP 342 list and ScriptHasOpSuccess on the one-byte script
// must all agree.
func TestSuccessOpcodesExhaustive(t *testing.T) {
	t.Parallel()

	count := 0
	for b := 0; b < 256; b++ {
		want := bip342IsOpSuccess(b)
		if want {
			count++
		}
		if got := successOpcodes[b]; got != want {
			t.Errorf("successOpcodes[%d] = %v, BIP 342 says %v", b,
				got, want)
		}
		if _, old := oldSuccessOpcodes[byte(b)]; old != want {
			t.Errorf("old map[%d] = %v, BIP 342 says %v", b, old,
				want)
		}

		// A lone data push opcode fails to parse, so the tokenizer
		// stops before reporting it; none of those are OP_SUCCESS.
		if got := ScriptHasOpSuccess([]byte{byte(b)}); got != want {
			t.Errorf("ScriptHasOpSuccess([%d]) = %v, want %v", b,
				got, want)
		}

		// After a valid leading push, the opcode must still be found.
		script := []byte{OP_DATA_1, 0x00, byte(b)}
		if b >= OP_DATA_1 && b <= OP_PUSHDATA4 {
			continue
		}
		if got := ScriptHasOpSuccess(script); got != want {
			t.Errorf("ScriptHasOpSuccess(%x) = %v, want %v", script,
				got, want)
		}
	}
	if count != 87 || len(oldSuccessOpcodes) != 87 {
		t.Fatalf("OP_SUCCESS count = %d (old map %d), want 87", count,
			len(oldSuccessOpcodes))
	}
}
