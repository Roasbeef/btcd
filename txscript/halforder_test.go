// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package txscript

import (
	"bytes"
	"math/big"
	"math/rand"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
)

// oldHalfOrder is the definition halfOrder had before it became a constant.
var oldHalfOrder = new(big.Int).Rsh(btcec.S256().N, 1)

// oldIsHighS is the comparison checkSignatureEncoding used before isHighS.
func oldIsHighS(s []byte) bool {
	return new(big.Int).SetBytes(s).Cmp(oldHalfOrder) > 0
}

// TestHalfOrderConstant proves the 32-byte halfOrder constant is exactly
// floor(N/2) for the secp256k1 group order N.
func TestHalfOrderConstant(t *testing.T) {
	t.Parallel()

	want := oldHalfOrder.FillBytes(make([]byte, 32))
	if !bytes.Equal(halfOrder[:], want) {
		t.Fatalf("halfOrder = %x, want %x", halfOrder[:], want)
	}
	if new(big.Int).SetBytes(halfOrder[:]).Cmp(oldHalfOrder) != 0 {
		t.Fatalf("halfOrder value mismatch")
	}
}

// TestIsHighSMatchesBigInt checks the byte-wise isHighS against the old
// big.Int comparison on boundary values and random inputs of many lengths.
func TestIsHighSMatchesBigInt(t *testing.T) {
	t.Parallel()

	check := func(s []byte) {
		t.Helper()
		if got, want := isHighS(s), oldIsHighS(s); got != want {
			t.Fatalf("isHighS(%x) = %v, big.Int says %v", s, got,
				want)
		}
	}

	fromBig := func(v *big.Int, n int) []byte {
		return v.FillBytes(make([]byte, n))
	}

	one := big.NewInt(1)
	n := btcec.S256().N
	two256 := new(big.Int).Lsh(one, 256)
	boundaries := []*big.Int{
		big.NewInt(0),
		big.NewInt(1),
		big.NewInt(0x7f),
		big.NewInt(0x80),
		big.NewInt(0xff),
		new(big.Int).Sub(oldHalfOrder, one),
		new(big.Int).Set(oldHalfOrder),
		new(big.Int).Add(oldHalfOrder, one),
		new(big.Int).Sub(n, one),
		new(big.Int).Set(n),
		new(big.Int).Add(n, one),
		new(big.Int).Sub(new(big.Int).Lsh(one, 248), one),
		new(big.Int).Lsh(one, 248),
		new(big.Int).Lsh(one, 255),
		new(big.Int).Sub(new(big.Int).Lsh(one, 255), one),
		new(big.Int).Sub(two256, one),
		new(big.Int).Set(two256),
		new(big.Int).Add(two256, one),
	}

	// Every boundary value in its minimal encoding and padded with up to
	// eight leading zero bytes.
	for _, v := range boundaries {
		minLen := (v.BitLen() + 7) / 8
		for pad := 0; pad <= 8; pad++ {
			check(fromBig(v, minLen+pad))
		}
	}

	// Empty and all-zero inputs of every length up to 40.
	for l := 0; l <= 40; l++ {
		check(make([]byte, l))
	}

	// Single-byte perturbations of halfOrder: every position, every value.
	for i := 0; i < 32; i++ {
		for b := 0; b < 256; b++ {
			s := halfOrder
			s[i] = byte(b)
			check(s[:])
			check(append([]byte{0x00}, s[:]...))
		}
	}

	rng := rand.New(rand.NewSource(0x5eed))

	// Uniform random 32-byte S values, and the same with the top bit
	// cleared so roughly half of them land on each side of halfOrder.
	for i := 0; i < 200000; i++ {
		var s [32]byte
		rng.Read(s[:])
		check(s[:])
		s[0] &= 0x7f
		check(s[:])
	}

	// Random values sharing a long prefix with halfOrder so the
	// comparison is decided deep inside the byte string.
	for i := 0; i < 100000; i++ {
		s := halfOrder
		k := rng.Intn(32)
		rng.Read(s[k:])
		check(s[:])
	}

	// Random lengths 0..40 with random leading zero padding.
	for i := 0; i < 100000; i++ {
		l := rng.Intn(41)
		s := make([]byte, l)
		rng.Read(s)
		if l > 0 && rng.Intn(2) == 0 {
			z := rng.Intn(l + 1)
			for j := 0; j < z; j++ {
				s[j] = 0
			}
		}
		check(s)
	}
}
