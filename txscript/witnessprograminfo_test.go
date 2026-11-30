// Copyright (c) 2013-2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package txscript

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// tokenizerWitnessProgramInfo is the tokenizer-based witness program parser
// that extractWitnessProgramInfo replaced: a small integer opcode followed by
// one canonical data push and nothing else.
func tokenizerWitnessProgramInfo(script []byte) (int, []byte, bool) {
	if len(script) < 4 || len(script) > 42 {
		return 0, nil, false
	}

	const scriptVersion = 0
	tokenizer := MakeScriptTokenizer(scriptVersion, script)
	if !tokenizer.Next() || !IsSmallInt(tokenizer.Opcode()) {
		return 0, nil, false
	}
	version := AsSmallInt(tokenizer.Opcode())

	if !tokenizer.Next() ||
		!isCanonicalPush(tokenizer.Opcode(), tokenizer.Data()) {

		return 0, nil, false
	}
	program := tokenizer.Data()

	valid := tokenizer.Done() && tokenizer.Err() == nil
	return version, program, valid
}

// witnessProgramCandidates returns scripts of the given length that start
// with the two bytes b0 and b1, with tails chosen so that OP_PUSHDATA1/2/4 in
// the second position read a length that covers the rest of the script, as
// well as all-zero and all-0xff tails.
func witnessProgramCandidates(n int, b0, b1 byte) [][]byte {
	if n < 2 {
		script := []byte{b0, b1}[:n]
		return [][]byte{script}
	}
	tails := [][]byte{
		bytes.Repeat([]byte{0x00}, n-2),
		bytes.Repeat([]byte{0xff}, n-2),
	}
	if n >= 3 {
		tail := bytes.Repeat([]byte{0x5a}, n-2)
		tail[0] = byte(n - 3)
		tails = append(tails, tail)
	}
	if n >= 4 {
		tail := bytes.Repeat([]byte{0x5a}, n-2)
		binary.LittleEndian.PutUint16(tail, uint16(n-4))
		tails = append(tails, tail)
	}
	if n >= 6 {
		tail := bytes.Repeat([]byte{0x5a}, n-2)
		binary.LittleEndian.PutUint32(tail, uint32(n-6))
		tails = append(tails, tail)
	}
	scripts := make([][]byte, 0, len(tails))
	for _, tail := range tails {
		script := append([]byte{b0, b1}, tail...)
		scripts = append(scripts, script)
	}
	return scripts
}

// TestExtractWitnessProgramInfoMatchesTokenizer checks the byte-wise
// extractWitnessProgramInfo against the tokenizer-based parser for every pair
// of leading bytes and every script length from 0 to 44: both agree on
// whether the script is a witness program and, when it is, on its version
// and program.
func TestExtractWitnessProgramInfoMatchesTokenizer(t *testing.T) {
	t.Parallel()

	valid := 0
	for n := 0; n <= 44; n++ {
		for b0 := 0; b0 < 256; b0++ {
			for b1 := 0; b1 < 256; b1++ {
				scripts := witnessProgramCandidates(n, byte(b0),
					byte(b1))
				for _, script := range scripts {
					wantVer, wantProg, wantOK :=
						tokenizerWitnessProgramInfo(script)
					ver, prog, ok := extractWitnessProgramInfo(script)
					if ok != wantOK {
						t.Fatalf("%x: valid %v, want %v",
							script, ok, wantOK)
					}
					if !ok {
						if ver != 0 || prog != nil {
							t.Fatalf("%x: invalid program "+
								"returned %d %x", script,
								ver, prog)
						}
						continue
					}
					valid++
					if ver != wantVer ||
						!bytes.Equal(prog, wantProg) {

						t.Fatalf("%x: got %d %x, want %d %x",
							script, ver, prog, wantVer,
							wantProg)
					}
				}
			}
		}
	}

	// Each of the 17 versions with each of the 39 program lengths is a
	// witness program, for each of the two tails that leave the second
	// byte alone (all-zero and all-0xff), plus the PUSHDATA-shaped tails
	// that happen to start with a valid length byte.
	if valid < 17*39*2 {
		t.Fatalf("only %d witness programs checked", valid)
	}
}
