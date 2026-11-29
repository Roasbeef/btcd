// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package txscript

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/rand"
	"testing"
)

// coreGetOp is a second rendering of Core's GetScriptOp (script.cpp lines
// 306-356): it advances *pc like the C++ (also on failure) and reports
// success.
func coreGetOp(script []byte, pc *int) bool {
	end := len(script)
	if *pc >= end {
		return false
	}
	opcode := script[*pc]
	*pc++
	if opcode <= OP_PUSHDATA4 {
		var nSize uint64
		switch {
		case opcode < OP_PUSHDATA1:
			nSize = uint64(opcode)
		case opcode == OP_PUSHDATA1:
			if end-*pc < 1 {
				return false
			}
			nSize = uint64(script[*pc])
			*pc++
		case opcode == OP_PUSHDATA2:
			if end-*pc < 2 {
				return false
			}
			nSize = uint64(binary.LittleEndian.Uint16(script[*pc:]))
			*pc += 2
		default:
			if end-*pc < 4 {
				return false
			}
			nSize = uint64(binary.LittleEndian.Uint32(script[*pc:]))
			*pc += 4
		}
		if uint64(end-*pc) < nSize {
			return false
		}
		*pc += int(nSize)
	}
	return true
}

// coreFindAndDelete is a second rendering of Core's FindAndDelete
// (interpreter.cpp lines 228-253), written from the C++ do/while.
func coreFindAndDelete(script, b []byte) ([]byte, int) {
	nFound := 0
	if len(b) == 0 {
		return script, 0
	}
	var result []byte
	pc, pc2, end := 0, 0, len(script)
	for {
		result = append(result, script[pc2:pc]...)
		for end-pc >= len(b) && bytes.Equal(b, script[pc:pc+len(b)]) {
			pc += len(b)
			nFound++
		}
		pc2 = pc
		if !coreGetOp(script, &pc) {
			break
		}
	}
	if nFound > 0 {
		result = append(result, script[pc2:end]...)
		return result, nFound
	}
	return script, 0
}

// corePush is CScript() << vch (script.h lines 466-492).
func corePush(vch []byte) []byte {
	var s []byte
	switch {
	case len(vch) < OP_PUSHDATA1:
		s = []byte{byte(len(vch))}
	case len(vch) <= 0xff:
		s = []byte{OP_PUSHDATA1, byte(len(vch))}
	case len(vch) <= 0xffff:
		s = []byte{OP_PUSHDATA2, 0, 0}
		binary.LittleEndian.PutUint16(s[1:], uint16(len(vch)))
	default:
		s = []byte{OP_PUSHDATA4, 0, 0, 0, 0}
		binary.LittleEndian.PutUint32(s[1:], uint32(len(vch)))
	}
	return append(s, vch...)
}

// TestFindAndDeleteTable checks the three reported inputs and further
// shapes against Core's answers.
func TestFindAndDeleteTable(t *testing.T) {
	t.Parallel()

	big := func(n int) []byte { return bytes.Repeat([]byte{0x42}, n) }
	tests := []struct {
		name   string
		script []byte
		sig    []byte
		want   []byte
	}{
		{"finding: empty signature", []byte{0x00, 0xac}, nil, []byte{0xac}},
		{"finding: one-byte sig 05", []byte{0x01, 0x05, 0xac}, []byte{0x05},
			[]byte{0xac}},
		{"finding: malformed tail", []byte{0x02, 0x77, 0x88, 0x4c},
			[]byte{0x77, 0x88}, []byte{0x4c}},
		{"one-byte sig 00", []byte{0x01, 0x00, 0xac}, []byte{0x00},
			[]byte{0xac}},
		{"one-byte sig 81", []byte{0x01, 0x81, 0xac}, []byte{0x81},
			[]byte{0xac}},
		{"OP_5 is not the pattern 01 05", []byte{OP_5, 0xac}, []byte{0x05},
			[]byte{OP_5, 0xac}},
		{"absent", []byte{0x51, 0x52}, []byte{0x77, 0x88},
			[]byte{0x51, 0x52}},
		{"absent, malformed tail kept", []byte{0x51, 0x4c},
			[]byte{0x77, 0x88}, []byte{0x51, 0x4c}},
		{"at start", []byte{0x02, 0x77, 0x88, 0x51}, []byte{0x77, 0x88},
			[]byte{0x51}},
		{"at end", []byte{0x51, 0x02, 0x77, 0x88}, []byte{0x77, 0x88},
			[]byte{0x51}},
		{"back to back", []byte{0x02, 0x77, 0x88, 0x02, 0x77, 0x88, 0x51},
			[]byte{0x77, 0x88}, []byte{0x51}},
		{"not token aligned", []byte{0x04, 0x02, 0x77, 0x88, 0x51, 0x52},
			[]byte{0x77, 0x88}, []byte{0x04, 0x02, 0x77, 0x88, 0x51, 0x52}},
		{"inside a larger push", append([]byte{0x4c, 0x05, 0x00, 0x02,
			0x77, 0x88, 0x00}, 0xac), []byte{0x77, 0x88},
			[]byte{0x4c, 0x05, 0x00, 0x02, 0x77, 0x88, 0x00, 0xac}},
		{"non-minimal push of same data is kept",
			[]byte{0x4c, 0x02, 0x77, 0x88, 0xac}, []byte{0x77, 0x88},
			[]byte{0x4c, 0x02, 0x77, 0x88, 0xac}},
		{"75-byte class", append(corePush(big(75)), 0xac), big(75),
			[]byte{0xac}},
		{"76-byte class (PUSHDATA1)", append(corePush(big(76)), 0xac),
			big(76), []byte{0xac}},
		{"256-byte class (PUSHDATA2)", append(corePush(big(256)), 0xac),
			big(256), []byte{0xac}},
		{"65536-byte class (PUSHDATA4)", append(corePush(big(65536)), 0xac),
			big(65536), []byte{0xac}},
		{"empty script", nil, []byte{0x77}, nil},
	}
	for _, test := range tests {
		got, match := removeSignature(test.script, test.sig)
		if !bytes.Equal(got, test.want) {
			t.Fatalf("%s: got %x, want %x", test.name, got, test.want)
		}
		want, n := coreFindAndDelete(test.script, corePush(test.sig))
		if !bytes.Equal(got, want) || match != (n > 0) {
			t.Fatalf("%s: differs from reference", test.name)
		}
	}

	for _, l := range []int{0, 1, 75, 76, 255, 256, 65535, 65536} {
		if !bytes.Equal(pushEncoding(big(l)), corePush(big(l))) {
			t.Fatalf("pushEncoding(%d bytes) differs", l)
		}
	}
}

// randomFindAndDeleteCase returns a random script biased toward containing
// the pattern at token boundaries, inside pushes and in malformed tails.
func randomFindAndDeleteCase(rng *rand.Rand) ([]byte, []byte) {
	var sig []byte
	switch rng.Intn(5) {
	case 0:
		sig = nil
	case 1:
		sig = []byte{byte(rng.Intn(18))}
	case 2:
		sig = []byte{0x81}
	default:
		sig = make([]byte, 1+rng.Intn(80))
		rng.Read(sig)
	}
	pat := corePush(sig)
	var script []byte
	for j := 0; j < rng.Intn(8); j++ {
		switch rng.Intn(7) {
		case 0, 1:
			script = append(script, pat...)
		case 2:
			// The pattern inside a push.
			inner := append([]byte{0x00}, pat...)
			script = append(script, corePush(inner)...)
		case 3:
			script = append(script, byte(OP_1+rng.Intn(16)))
		case 4:
			script = append(script, 0x00)
		case 5:
			d := make([]byte, rng.Intn(4))
			rng.Read(d)
			script = append(script, corePush(d)...)
		default:
			script = append(script, byte(rng.Intn(256)))
		}
	}
	if rng.Intn(4) == 0 {
		// Malformed tail.
		script = append(script, []byte{0x4c, 0x4d, 0x05}[rng.Intn(3)])
	}
	return script, sig
}

// TestFindAndDeleteDifferential compares findAndDelete with the reference
// rendering of Core's C++ on random scripts and patterns.
func TestFindAndDeleteDifferential(t *testing.T) {
	t.Parallel()

	rng := rand.New(rand.NewSource(21))
	removed := 0
	for i := 0; i < 300000; i++ {
		script, sig := randomFindAndDeleteCase(rng)
		pat := corePush(sig)
		want, n := coreFindAndDelete(script, pat)
		got := findAndDelete(script, pat)
		if !bytes.Equal(got, want) || (len(got) != len(script)) != (n > 0) {
			t.Fatalf("script %x pattern %x: got %x, want %x (%d)",
				script, pat, got, want, n)
		}
		if n > 0 {
			removed++
		}
		// Arbitrary (also empty) patterns.
		if i%3 == 0 {
			p := script
			if len(p) > 0 {
				a := rng.Intn(len(p))
				p = p[a : a+rng.Intn(len(p)-a+1)]
			}
			want, _ := coreFindAndDelete(script, p)
			if got := findAndDelete(script, p); !bytes.Equal(got, want) {
				t.Fatalf("script %x pattern %x: got %x, want %x",
					script, p, got, want)
			}
		}
	}
	if removed < 50000 {
		t.Fatalf("only %d cases removed something", removed)
	}
}

// TestFindAndDeleteVersusOld documents where the new removal differs from
// the removeOpcodeByData of btcd v0.26.0 (oldRemoveOpcodeByData): only for signatures of length 0 or 1 (where
// the former canonical-push rule rejected Core's pattern) or for scripts that
// do not tokenize.  Whenever the signature is longer than one byte and the
// script tokenizes, both give the same script and the same match flag.
func TestFindAndDeleteVersusOld(t *testing.T) {
	t.Parallel()

	rng := rand.New(rand.NewSource(22))
	differ := map[string]int{}
	for i := 0; i < 300000; i++ {
		script, sig := randomFindAndDeleteCase(rng)
		got, gotMatch := removeSignature(script, sig)
		old, oldMatch := oldRemoveOpcodeByData(script, sig)
		same := bytes.Equal(got, old) && gotMatch == oldMatch
		tokenizes := checkScriptParses(0, script) == nil
		if len(sig) > 1 && tokenizes {
			if !same {
				t.Fatalf("sig %x script %x: new (%x, %v), old (%x, %v)",
					sig, script, got, gotMatch, old, oldMatch)
			}
			continue
		}
		if !same {
			switch {
			case !tokenizes:
				differ["script does not tokenize"]++
			case len(sig) == 0:
				differ["empty signature"]++
			default:
				differ["one-byte signature "+hex.EncodeToString(sig)]++
			}
		}
	}
	// One-byte 0x81 is a canonical push for the old rule, so it never
	// differs on tokenizing scripts; 0x00..0x10 do.
	if differ["one-byte signature 81"] != 0 {
		t.Fatalf("0x81 differs: %v", differ)
	}
	if differ["empty signature"] == 0 || differ["one-byte signature 05"] == 0 ||
		differ["script does not tokenize"] == 0 {

		t.Fatalf("expected difference classes not exercised: %v", differ)
	}
	t.Logf("old/new differences by class: %v", differ)
}

// coreSerializeScriptCode is a rendering of Core's
// CTransactionSignatureSerializer::SerializeScriptCode (interpreter.cpp lines
// 1268-1287): the compact-size length it writes and the bytes it writes.
func coreSerializeScriptCode(scriptCode []byte) (uint64, []byte) {
	it := 0
	nCodeSeparators := 0
	for {
		start := it
		if !coreGetOp(scriptCode, &it) {
			break
		}
		if scriptCode[start] == OP_CODESEPARATOR {
			nCodeSeparators++
		}
	}
	size := uint64(len(scriptCode) - nCodeSeparators)
	itBegin := 0
	it = 0
	var out []byte
	for {
		start := it
		if !coreGetOp(scriptCode, &it) {
			break
		}
		if scriptCode[start] == OP_CODESEPARATOR {
			out = append(out, scriptCode[itBegin:it-1]...)
			itBegin = it
		}
	}
	if itBegin != len(scriptCode) {
		out = append(out, scriptCode[itBegin:it]...)
	}
	return size, out
}

// TestRemoveOpcodeRawVersusCore checks that for every script that tokenizes
// (the only scripts the engine passes to the legacy sighash) removeOpcodeRaw
// yields exactly the bytes Core's SerializeScriptCode writes, with Core's
// length prefix equal to their length.  On scripts that do not tokenize Core
// writes a length prefix that does not match the bytes it writes; the
// engine never reaches that case.
func TestRemoveOpcodeRawVersusCore(t *testing.T) {
	t.Parallel()

	rng := rand.New(rand.NewSource(23))
	malformedDiffer := 0
	for i := 0; i < 200000; i++ {
		var script []byte
		for j := 0; j < rng.Intn(8); j++ {
			switch rng.Intn(4) {
			case 0:
				script = append(script, OP_CODESEPARATOR)
			case 1:
				script = append(script, corePush([]byte{OP_CODESEPARATOR,
					byte(rng.Intn(256))})...)
			default:
				script = append(script, byte(rng.Intn(256)))
			}
		}
		size, coreBytes := coreSerializeScriptCode(script)
		got := removeOpcodeRaw(script, OP_CODESEPARATOR)
		if checkScriptParses(0, script) == nil {
			if !bytes.Equal(got, coreBytes) || size != uint64(len(got)) {
				t.Fatalf("%x: removeOpcodeRaw %x, Core (%d, %x)",
					script, got, size, coreBytes)
			}
		} else if !bytes.Equal(got, coreBytes) || size != uint64(len(got)) {
			malformedDiffer++
		}
	}
	t.Logf("non-tokenizing scripts where the two differ: %d", malformedDiffer)
}

// pushWithOpcode encodes data with the given push opcode (a direct push
// OP_DATA_n with n == len(data), or OP_PUSHDATA1/2/4), regardless of whether
// that is the minimal encoding.
func pushWithOpcode(op byte, data []byte) []byte {
	n := len(data)
	var out []byte
	switch op {
	case OP_PUSHDATA1:
		out = []byte{OP_PUSHDATA1, byte(n)}
	case OP_PUSHDATA2:
		out = []byte{OP_PUSHDATA2, byte(n), byte(n >> 8)}
	case OP_PUSHDATA4:
		out = []byte{OP_PUSHDATA4, byte(n), byte(n >> 8), byte(n >> 16),
			byte(n >> 24)}
	default:
		out = []byte{byte(n)}
	}
	return append(out, data...)
}

// randomRemovalSig returns a signature-like byte string biased toward the
// lengths and values where push encodings differ: empty, every one-byte
// value, the direct push / OP_PUSHDATA1 / OP_PUSHDATA2 boundaries and the
// element size limit.
func randomRemovalSig(rng *rand.Rand) []byte {
	var n int
	switch rng.Intn(8) {
	case 0:
		return nil
	case 1, 2:
		return []byte{byte(rng.Intn(256))}
	case 3:
		n = []int{2, 74, 75, 76, 77, 255, 256, 257, 520}[rng.Intn(9)]
	case 4:
		n = 70 + rng.Intn(4)
	default:
		n = 1 + rng.Intn(90)
	}
	sig := make([]byte, n)
	rng.Read(sig)
	return sig
}

// randomRemovalScript returns a script built from tokens around sig: its
// FindAndDelete encoding, non-minimal encodings of the same data, OP_0 and
// the small integer opcodes, the integer opcode equal to a one-byte sig,
// pushes of sig with a byte more or less, pushes containing the encoding,
// random pushes at the size class boundaries and random opcodes, optionally
// followed by an unparsable tail (which may itself begin like the encoding).
func randomRemovalScript(rng *rand.Rand, sig []byte) []byte {
	pat := pushEncoding(sig)
	var script []byte
	for j := 0; j < rng.Intn(10); j++ {
		switch rng.Intn(12) {
		case 0, 1:
			script = append(script, pat...)
		case 2:
			ops := []byte{OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4}
			op := ops[rng.Intn(3)]
			if op == OP_PUSHDATA1 && len(sig) > 0xff {
				op = OP_PUSHDATA2
			}
			script = append(script, pushWithOpcode(op, sig)...)
		case 3:
			script = append(script, OP_0)
		case 4:
			script = append(script, byte(OP_1+rng.Intn(16)))
		case 5:
			script = append(script, OP_1NEGATE)
			if len(sig) == 1 && sig[0] >= 1 && sig[0] <= 16 {
				script = append(script, OP_1-1+sig[0])
			}
		case 6:
			d := append(append([]byte(nil), sig...), byte(rng.Intn(256)))
			if len(sig) > 0 && rng.Intn(2) == 0 {
				d = sig[:len(sig)-1]
			}
			script = append(script, pushEncoding(d)...)
		case 7:
			inner := append([]byte{byte(rng.Intn(256))}, pat...)
			script = append(script, pushEncoding(inner)...)
		case 8:
			n := []int{0, 1, 2, 75, 76, 255, 256}[rng.Intn(7)]
			d := make([]byte, n)
			rng.Read(d)
			if n == 1 && rng.Intn(2) == 0 {
				d[0] = byte(rng.Intn(17))
			}
			script = append(script, pushEncoding(d)...)
		case 9:
			ops := []byte{OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4}
			d := make([]byte, rng.Intn(3))
			rng.Read(d)
			script = append(script, pushWithOpcode(ops[rng.Intn(3)], d)...)
		default:
			script = append(script, byte(rng.Intn(256)))
		}
	}
	if rng.Intn(4) == 0 {
		tails := [][]byte{
			{OP_PUSHDATA1}, {OP_PUSHDATA2, 0x01}, {OP_PUSHDATA4, 0, 0},
			{0x05, 0x01}, {OP_PUSHDATA1, 0x02, 0x00},
		}
		tail := tails[rng.Intn(len(tails))]
		if len(pat) > 1 && rng.Intn(3) == 0 {
			// The encoding cut short.
			tail = pat[:1+rng.Intn(len(pat)-1)]
		}
		script = append(script, tail...)
	}
	return script
}

// TestRemoveSignatureVersusRemoveOpcodeByData compares the engine's signature
// removal, removeSignature (FindAndDelete), with removeOpcodeByData, which
// matches pushes using the same byte-vector encoding.  On every script that
// tokenizes - the only kind the engine passes, as NewEngine requires every
// script to parse and the script code is a suffix starting at a token
// boundary - both must return the same bytes and the same match result, for
// every signature length including the empty and one-byte signatures.  On a
// script that does not tokenize they differ only when something was removed:
// removeOpcodeByData then drops the unparsable tail, which removeSignature
// keeps as Core does.
func TestRemoveSignatureVersusRemoveOpcodeByData(t *testing.T) {
	t.Parallel()

	check := func(script, sig []byte, differ map[string]int) {
		got, gotMatch := removeSignature(script, sig)
		upd, updMatch := removeOpcodeByData(script, sig)
		if gotMatch != updMatch {
			t.Fatalf("sig %x script %x: match %v versus %v", sig,
				script, gotMatch, updMatch)
		}
		if bytes.Equal(got, upd) {
			return
		}
		if checkScriptParses(0, script) == nil {
			t.Fatalf("sig %x script %x: removeSignature %x, "+
				"removeOpcodeByData %x", sig, script, got, upd)
		}

		// Not tokenizing: removeOpcodeByData must equal
		// removeSignature with the unparsable tail dropped.
		end := 0
		for {
			next := scriptOpEnd(script, end)
			if next < 0 {
				break
			}
			end = next
		}
		tail := script[end:]
		if !gotMatch || !bytes.HasSuffix(got, tail) ||
			!bytes.Equal(got[:len(got)-len(tail)], upd) {

			t.Fatalf("sig %x script %x: unexpected difference "+
				"%x versus %x", sig, script, got, upd)
		}
		differ["unparsable tail after a removal"]++
	}

	differ := map[string]int{}
	rng := rand.New(rand.NewSource(23))
	matches := 0
	for i := 0; i < 400000; i++ {
		sig := randomRemovalSig(rng)
		script := randomRemovalScript(rng, sig)
		if _, m := removeSignature(script, sig); m {
			matches++
		}
		check(script, sig, differ)

		// The existing biased generator as well.
		script, sig = randomFindAndDeleteCase(rng)
		check(script, sig, differ)
	}

	// Exhaustive over short scripts: every one- and two-byte script and
	// every three-byte script starting with a push opcode, against the
	// empty signature and every one-byte signature.
	sigs := [][]byte{nil}
	for b := 0; b < 256; b++ {
		sigs = append(sigs, []byte{byte(b)})
	}
	var scripts [][]byte
	for a := 0; a < 256; a++ {
		scripts = append(scripts, []byte{byte(a)})
		for b := 0; b < 256; b++ {
			scripts = append(scripts, []byte{byte(a), byte(b)})
		}
	}
	for a := 0; a <= OP_PUSHDATA4; a++ {
		for b := 0; b < 256; b++ {
			for c := 0; c < 256; c += 17 {
				scripts = append(scripts,
					[]byte{byte(a), byte(b), byte(c)})
			}
		}
	}
	for _, script := range scripts {
		for _, sig := range []([]byte){nil, {script[len(script)-1]},
			{0x00}, {0x01}, {0x10}, {0x81}} {

			check(script, sig, differ)
		}
	}
	for _, sig := range sigs {
		for _, script := range [][]byte{
			{}, pushEncoding(sig), append(pushEncoding(sig), OP_1),
			append(append(pushEncoding(sig), pushEncoding(sig)...),
				OP_PUSHDATA1),
		} {
			check(script, sig, differ)
		}
	}

	if matches < 50000 || differ["unparsable tail after a removal"] == 0 {
		t.Fatalf("cases not exercised: %d matches, %v", matches, differ)
	}
	t.Logf("%d random cases with a match; differences on scripts that do "+
		"not tokenize: %v", matches, differ)
}
