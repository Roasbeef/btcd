// Copyright (c) 2013-2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package txscript

import (
	"bytes"
	"reflect"
	"testing"
)

// builderPushScript is the single canonical push the script builder makes.
func builderPushScript(data []byte) ([]byte, error) {
	return NewScriptBuilder().AddData(data).Script()
}

// builderP2PKHScript is the pay-to-pubkey-hash script the script builder
// makes.
func builderP2PKHScript(hash []byte) ([]byte, error) {
	return NewScriptBuilder().AddOp(OP_DUP).AddOp(OP_HASH160).
		AddData(hash).AddOp(OP_EQUALVERIFY).AddOp(OP_CHECKSIG).
		Script()
}

// patternData returns n bytes whose values depend on n and seed, so that the
// one-byte cases cover the small integers, 0x81 and other values.
func patternData(n int, seed byte) []byte {
	data := make([]byte, n)
	for i := range data {
		data[i] = byte(i)*7 + seed
	}
	return data
}

// TestCanonicalDataPushScriptMatchesBuilder checks canonicalDataPushScript
// against the script builder for every data length up to past the maximum
// element size and for each one-byte value.
func TestCanonicalDataPushScriptMatchesBuilder(t *testing.T) {
	t.Parallel()

	check := func(data []byte) {
		t.Helper()
		got, gotErr := canonicalDataPushScript(data)
		want, wantErr := builderPushScript(data)
		if !reflect.DeepEqual(gotErr, wantErr) {
			t.Fatalf("len %d: err %v, want %v", len(data), gotErr,
				wantErr)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("len %d: script %x, want %x", len(data), got,
				want)
		}
	}
	for n := 0; n <= MaxScriptElementSize+2; n++ {
		check(patternData(n, 0x5a))
		check(patternData(n, 0x00))
	}
	for v := 0; v < 256; v++ {
		check([]byte{byte(v)})
	}
	check(nil)
}

// TestCanonicalDataPushScriptFresh checks that canonicalDataPushScript of a
// witness program returns a slice that does not alias its input.
func TestCanonicalDataPushScriptFresh(t *testing.T) {
	t.Parallel()

	data := patternData(32, 1)
	script, err := canonicalDataPushScript(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	script[1] ^= 0xff
	if data[0] != 1 {
		t.Fatalf("result aliases its input")
	}
}

// TestPayToPubKeyHashScriptMatchesBuilder checks payToPubKeyHashScript
// against the script builder for hash lengths around 20 and for several
// 20-byte hashes.
func TestPayToPubKeyHashScriptMatchesBuilder(t *testing.T) {
	t.Parallel()

	check := func(hash []byte) {
		t.Helper()
		got, gotErr := payToPubKeyHashScript(hash)
		want, wantErr := builderP2PKHScript(hash)
		if !reflect.DeepEqual(gotErr, wantErr) {
			t.Fatalf("len %d: err %v, want %v", len(hash), gotErr,
				wantErr)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("len %d: script %x, want %x", len(hash), got,
				want)
		}
	}
	for n := 0; n <= 80; n++ {
		check(patternData(n, 3))
	}
	for seed := 0; seed < 256; seed += 17 {
		check(patternData(20, byte(seed)))
	}
	check(nil)

	hash := patternData(20, 9)
	script, _ := payToPubKeyHashScript(hash)
	if len(script) != 25 || !IsPayToPubKeyHash(script) {
		t.Fatalf("script %x is not a pay-to-pubkey-hash script", script)
	}
	script[3] ^= 0xff
	if hash[0] != 9 {
		t.Fatalf("result aliases its input")
	}
}
