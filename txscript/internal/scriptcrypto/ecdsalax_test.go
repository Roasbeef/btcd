// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package scriptcrypto

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"math/rand"
	"testing"
)

// coreLaxReference is a second, independent rendering of Bitcoin Core
// v28.0's ecdsa_signature_parse_der_lax (src/pubkey.cpp lines 43-183),
// written from the C text with a cursor and math/big rather than by copying
// parseDERLax.  It returns ok == false where Core returns 0, and otherwise the
// r and s of the resulting secp256k1_ecdsa_signature.
func coreLaxReference(in []byte) (r, s *big.Int, ok bool) {
	pos := 0
	n := len(in)
	byteAt := func() (int, bool) {
		if pos == n {
			return 0, false
		}
		b := int(in[pos])
		pos++
		return b, true
	}
	// readLen reads an integer length (short form, or long form with
	// leading zero length bytes skipped and fewer than 4 left).
	readLen := func() (int, bool) {
		lb, ok := byteAt()
		if !ok {
			return 0, false
		}
		if lb < 0x80 {
			return lb, true
		}
		lb -= 0x80
		if lb > n-pos {
			return 0, false
		}
		for lb > 0 && in[pos] == 0 {
			pos++
			lb--
		}
		if lb >= 4 {
			return 0, false
		}
		v := 0
		for ; lb > 0; lb-- {
			v = v*256 + int(in[pos])
			pos++
		}
		return v, true
	}
	zero := func() (*big.Int, *big.Int, bool) {
		return new(big.Int), new(big.Int), true
	}

	if b, ok := byteAt(); !ok || b != 0x30 {
		return nil, nil, false
	}
	lb, ok := byteAt()
	if !ok {
		return nil, nil, false
	}
	if lb >= 0x80 {
		if lb-0x80 > n-pos {
			return nil, nil, false
		}
		pos += lb - 0x80
	}
	if b, ok := byteAt(); !ok || b != 0x02 {
		return nil, nil, false
	}
	rl, ok := readLen()
	if !ok || rl > n-pos {
		return nil, nil, false
	}
	rb := in[pos : pos+rl]
	pos += rl
	if b, ok := byteAt(); !ok || b != 0x02 {
		return nil, nil, false
	}
	sl, ok := readLen()
	if !ok || sl > n-pos {
		return nil, nil, false
	}
	sb := in[pos : pos+sl]

	rb = bytes.TrimLeft(rb, "\x00")
	sb = bytes.TrimLeft(sb, "\x00")
	if len(rb) > 32 || len(sb) > 32 {
		return zero()
	}
	r = new(big.Int).SetBytes(rb)
	s = new(big.Int).SetBytes(sb)
	if r.Cmp(curveN) >= 0 || s.Cmp(curveN) >= 0 {
		return zero()
	}
	return r, s, true
}

// checkAgainstReference compares parseDERLax with the reference rendering.
func checkAgainstReference(t *testing.T, sig []byte) laxSignature {
	t.Helper()
	got := parseDERLax(sig)
	r, s, ok := coreLaxReference(sig)
	if got.parsed != ok {
		t.Fatalf("%x: parsed %v, reference %v", sig, got.parsed, ok)
	}
	if ok {
		var wr, ws [32]byte
		r.FillBytes(wr[:])
		s.FillBytes(ws[:])
		if got.r != wr || got.s != ws {
			t.Fatalf("%x: (%x, %x), reference (%x, %x)", sig, got.r,
				got.s, wr, ws)
		}
	} else if got.r != [32]byte{} || got.s != [32]byte{} {
		t.Fatalf("%x: unparsed result has values", sig)
	}
	return got
}

// TestParseDERLaxTable checks the two finding inputs and a table of forms
// Core's lax parser accepts or rejects.
func TestParseDERLaxTable(t *testing.T) {
	one := [32]byte{31: 1}
	var zero [32]byte
	tests := []struct {
		name   string
		hex    string
		parsed bool
		r, s   [32]byte
	}{
		{"finding: long-form sequence length", "308106020101020101", true, one, one},
		{"finding: sequence length mismatch", "300702010102010100", true, one, one},
		{"strict DER", "3006020101020101", true, one, one},
		{"trailing garbage after s", "3006020101020101deadbeef", true, one, one},
		{"long-form R length", "300702810101020101", true, one, one},
		{"long-form lengths with zero length bytes", "30080283000001010201" + "01", true, one, one},
		{"excess leading zero content", "300802030000010201" + "01", true, one, one},
		{"negative-looking integers are unsigned", "30060201ff0201ff", true,
			[32]byte{31: 0xff}, [32]byte{31: 0xff}},
		{"zero-length R", "30050200020101", true, zero, one},
		{"zero-length S", "30050201010200", true, one, zero},
		{"overlong R -> zero signature", "3027022101" + "0101010101010101010101010101010101010101010101010101010101010101" + "020101",
			true, zero, zero},
		{"33 bytes with leading zero is fine", "3027022100" + "0101010101010101010101010101010101010101010101010101010101010101" + "020101",
			true, [32]byte{0: 1, 1: 1, 2: 1, 3: 1, 4: 1, 5: 1, 6: 1, 7: 1, 8: 1, 9: 1, 10: 1, 11: 1, 12: 1, 13: 1, 14: 1, 15: 1, 16: 1, 17: 1, 18: 1, 19: 1, 20: 1, 21: 1, 22: 1, 23: 1, 24: 1, 25: 1, 26: 1, 27: 1, 28: 1, 29: 1, 30: 1, 31: 1}, one},
		{"r = n -> zero signature", "3026022100" + "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141" + "020101",
			true, zero, zero},
		{"empty", "", false, zero, zero},
		{"wrong sequence tag", "3106020101020101", false, zero, zero},
		{"missing sequence length", "30", false, zero, zero},
		{"long-form sequence length too long", "3085", false, zero, zero},
		{"wrong R tag", "3006030101020101", false, zero, zero},
		{"R longer than input", "3006020501020101", false, zero, zero},
		{"leading zero length bytes skipped", "300a028400000001010201" + "01", true, one, one},
		{"length of length >= 4 after zeros", "300a028401000000010201" + "01", false, zero, zero},
		{"missing S", "3003020101", false, zero, zero},
		{"S longer than input", "3006020101020201", false, zero, zero},
	}
	for _, test := range tests {
		sig, err := hex.DecodeString(test.hex)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		got := checkAgainstReference(t, sig)
		if got.parsed != test.parsed || got.r != test.r || got.s != test.s {
			t.Fatalf("%s: got %+v", test.name, got)
		}
		inRange := test.parsed && test.r != zero && test.s != zero
		if ECDSASignatureParses(sig) != inRange {
			t.Fatalf("%s: ECDSASignatureParses = %v", test.name, !inRange)
		}
	}
}

// laxReencodings returns encodings of (r, s) that only Core's lax parser
// accepts: long-form lengths, wrong sequence length, extra leading zeros,
// trailing garbage.
func laxReencodings(rng *rand.Rand, r, s []byte) [][]byte {
	strip := func(b []byte) []byte { return bytes.TrimLeft(b, "\x00") }
	r, s = strip(r), strip(s)
	var out [][]byte
	body := func(rEnc, sEnc []byte) []byte {
		return append(append([]byte(nil), rEnc...), sEnc...)
	}
	short := func(v []byte) []byte {
		return append([]byte{0x02, byte(len(v))}, v...)
	}
	long := func(v []byte) []byte {
		return append([]byte{0x02, 0x82, 0x00, byte(len(v))}, v...)
	}
	padded := func(v []byte) []byte {
		p := append(make([]byte, 1+rng.Intn(10)), v...)
		return short(p)
	}
	for _, b := range [][]byte{body(long(r), long(s)), body(padded(r),
		padded(s)), body(short(r), long(s))} {

		out = append(out, append([]byte{0x30, 0x81, byte(len(b))}, b...))
		out = append(out, append([]byte{0x30, byte(rng.Intn(256) & 0x7f)},
			b...))
		g := append([]byte{0x30, byte(len(b) & 0x7f)}, b...)
		out = append(out, append(g, 0xde, 0xad))
	}
	return out
}

// TestParseDERLaxDifferential fuzzes parseDERLax against the reference
// rendering with structured and random inputs.
func TestParseDERLaxDifferential(t *testing.T) {
	rng := rand.New(rand.NewSource(17))
	for i := 0; i < 300000; i++ {
		var sig []byte
		switch rng.Intn(4) {
		case 0:
			sig = make([]byte, rng.Intn(80))
			rng.Read(sig)
			if len(sig) > 0 {
				sig[0] = 0x30
			}
		case 1:
			sig = randomECDSASig(rng)
		default:
			r := randomInt(rng, rng.Intn(36))
			s := randomInt(rng, rng.Intn(36))
			encs := laxReencodings(rng, r, s)
			sig = encs[rng.Intn(len(encs))]
			if rng.Intn(3) == 0 && len(sig) > 0 {
				sig[rng.Intn(len(sig))] = byte(rng.Intn(256))
			}
			if rng.Intn(4) == 0 {
				sig = sig[:rng.Intn(len(sig)+1)]
			}
		}
		checkAgainstReference(t, sig)
	}
}

// TestNormalizeS checks normalizeS against math/big: s > n/2 becomes n - s,
// others are unchanged.
func TestNormalizeS(t *testing.T) {
	half := new(big.Int).Rsh(curveN, 1)
	rng := rand.New(rand.NewSource(18))
	one := big.NewInt(1)
	vals := []*big.Int{big.NewInt(1), new(big.Int).Set(half),
		new(big.Int).Add(half, one), new(big.Int).Sub(curveN, one)}
	for i := 0; i < 100000; i++ {
		vals = append(vals, new(big.Int).Add(new(big.Int).Rand(rng,
			new(big.Int).Sub(curveN, one)), one))
	}
	for _, v := range vals {
		var in [32]byte
		v.FillBytes(in[:])
		want := v
		if v.Cmp(half) > 0 {
			want = new(big.Int).Sub(curveN, v)
		}
		out := normalizeS(in)
		if new(big.Int).SetBytes(out[:]).Cmp(want) != 0 {
			t.Fatalf("normalizeS(%x) = %x", in, out)
		}
	}
}

// TestScalarInRange checks the [1, n-1] check.
func TestScalarInRange(t *testing.T) {
	one := big.NewInt(1)
	for _, c := range []struct {
		v    *big.Int
		want bool
	}{
		{big.NewInt(0), false}, {big.NewInt(1), true},
		{new(big.Int).Sub(curveN, one), true}, {curveN, false},
		{new(big.Int).Add(curveN, one), false},
	} {
		b := c.v.FillBytes(make([]byte, 32))
		if ScalarInRange(b) != c.want {
			t.Fatalf("ScalarInRange(%x) != %v", b, c.want)
		}
	}
	if ScalarInRange(make([]byte, 31)) {
		t.Fatalf("short value accepted")
	}
}
