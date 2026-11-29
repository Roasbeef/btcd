// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package txscript

import "bytes"

// This file holds the removal of signatures from the script code before a
// legacy (base sig version) signature check, written to follow Bitcoin Core
// v28.0 exactly: FindAndDelete (src/script/interpreter.cpp lines 228-253)
// applied to the pattern CScript() << vchSig (src/script/script.h lines
// 466-492), with tokens delimited as GetScriptOp does (src/script/script.cpp
// lines 306-356).  It is plain Go over byte slices with int indices.

// pushEncoding returns Core's CScript::operator<<(const std::vector<unsigned
// char>&) encoding of data (script.h lines 466-492): the length byte for
// 0..75 bytes (so the empty vector is the single byte 0x00), OP_PUSHDATA1 and
// a 1-byte length for 76..255, OP_PUSHDATA2 and a 2-byte little-endian length
// for 256..65535, OP_PUSHDATA4 and a 4-byte little-endian length otherwise,
// followed by the data.  There is no OP_0/OP_1..OP_16/OP_1NEGATE conversion.
func pushEncoding(data []byte) []byte {
	n := len(data)
	var out []byte
	if n < OP_PUSHDATA1 {
		out = make([]byte, 0, 1+n)
		out = append(out, byte(n))
	} else if n <= 0xff {
		out = make([]byte, 0, 2+n)
		out = append(out, OP_PUSHDATA1, byte(n))
	} else if n <= 0xffff {
		out = make([]byte, 0, 3+n)
		out = append(out, OP_PUSHDATA2, byte(n), byte(n>>8))
	} else {
		out = make([]byte, 0, 5+n)
		out = append(out, OP_PUSHDATA4, byte(n), byte(n>>8), byte(n>>16),
			byte(n>>24))
	}
	return append(out, data...)
}

// scriptOpEnd returns the offset just past the script token starting at pc,
// or -1 where Core's GetScriptOp (script.cpp lines 306-356) returns false: pc
// at or past the end, or a push whose length bytes or data run past the end.
func scriptOpEnd(script []byte, pc int) int {
	n := len(script)
	if pc >= n {
		return -1
	}
	opcode := int(script[pc])
	pc++
	if opcode > OP_PUSHDATA4 {
		return pc
	}

	size := 0
	if opcode < OP_PUSHDATA1 {
		size = opcode
	} else if opcode == OP_PUSHDATA1 {
		if n-pc < 1 {
			return -1
		}
		size = int(script[pc])
		pc++
	} else if opcode == OP_PUSHDATA2 {
		if n-pc < 2 {
			return -1
		}
		size = int(script[pc]) | int(script[pc+1])<<8
		pc += 2
	} else {
		if n-pc < 4 {
			return -1
		}
		size = int(script[pc]) | int(script[pc+1])<<8 |
			int(script[pc+2])<<16 | int(script[pc+3])<<24
		pc += 4
	}
	if n-pc < size {
		return -1
	}
	return pc + size
}

// findAndDelete is Core's FindAndDelete(script, pattern) (interpreter.cpp
// lines 228-253).  At every token boundary - the start, and after each token
// that parses - it removes all back-to-back occurrences of pattern that start
// there; it then keeps the next token.  When a token fails to parse, scanning
// stops and the rest of the script is kept unchanged.  An empty pattern
// removes nothing.  If nothing was removed the original script is returned
// (including any unparsable tail); otherwise a new slice, strictly shorter
// than script, so a caller can test for a removal by comparing lengths.
func findAndDelete(script, pattern []byte) []byte {
	m := len(pattern)
	if m == 0 {
		return script
	}

	n := len(script)
	result := make([]byte, 0, n)
	found := false
	pc := 0
	pc2 := 0
	for {
		result = append(result, script[pc2:pc]...)
		for n-pc >= m && bytes.Equal(script[pc:pc+m], pattern) {
			pc += m
			found = true
		}
		pc2 = pc
		next := scriptOpEnd(script, pc)
		if next < 0 {
			break
		}
		pc = next
	}

	if !found {
		return script
	}
	return append(result, script[pc2:]...)
}

// removeSignature removes the signature sig (with its sighash type byte) from
// the script code as Core does for the base sig version:
// FindAndDelete(scriptCode, CScript() << vchSig).  It returns the new script
// code and whether anything was removed (Core's found > 0).
func removeSignature(scriptCode, sig []byte) ([]byte, bool) {
	result := findAndDelete(scriptCode, pushEncoding(sig))
	return result, len(result) != len(scriptCode)
}
