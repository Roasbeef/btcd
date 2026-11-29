// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package scriptcrypto

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"math/big"
	"math/rand"
	"reflect"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chainhash/v2"
	"golang.org/x/crypto/ripemd160"
)

var (
	curveP = btcec.S256().P
	curveN = btcec.S256().N
)

// TestHashes checks the hash wrappers against the libraries they wrap.
func TestHashes(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 2000; i++ {
		data := make([]byte, rng.Intn(300))
		rng.Read(data)
		if i == 0 {
			data = nil
		}

		if got, want := Sha256(data), sha256.Sum256(data); got != want {
			t.Fatalf("Sha256 mismatch")
		}
		if got, want := Sha1(data), sha1.Sum(data); got != want {
			t.Fatalf("Sha1 mismatch")
		}
		r := ripemd160.New()
		r.Write(data)
		if got := Ripemd160(data); !bytes.Equal(got[:], r.Sum(nil)) {
			t.Fatalf("Ripemd160 mismatch")
		}
		s := sha256.Sum256(data)
		r = ripemd160.New()
		r.Write(s[:])
		if got := Hash160(data); !bytes.Equal(got[:], r.Sum(nil)) {
			t.Fatalf("Hash160 mismatch")
		}
		if got := Hash256(data); !bytes.Equal(got[:],
			chainhash.DoubleHashB(data)) {

			t.Fatalf("Hash256 mismatch")
		}
		ss := sha256.Sum256(s[:])
		if Hash256(data) != ss {
			t.Fatalf("Hash256 is not sha256(sha256)")
		}

		tags := [][]byte{chainhash.TagTapLeaf, chainhash.TagTapBranch,
			chainhash.TagTapTweak, chainhash.TagTapSighash,
			[]byte("other tag"), nil}
		for _, tag := range tags {
			th := sha256.Sum256(tag)
			h := sha256.New()
			h.Write(th[:])
			h.Write(th[:])
			h.Write(data)
			if got := TaggedHash(tag, data); !bytes.Equal(got[:],
				h.Sum(nil)) {

				t.Fatalf("TaggedHash(%q) mismatch", tag)
			}
		}
	}
}

// specScalar implements "with leading zero bytes removed is at most 32
// bytes and 1 <= int(X) <= n-1".
func specScalar(b []byte) bool {
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	if len(b) > 32 {
		return false
	}
	v := new(big.Int).SetBytes(b)
	return v.Sign() > 0 && v.Cmp(curveN) < 0
}

// specCanonical implements the DER canonical integer encoding condition.
func specCanonical(b []byte) bool {
	if b[0]&0x80 != 0 {
		return false
	}
	if len(b) > 1 && b[0] == 0x00 && b[1]&0x80 == 0 {
		return false
	}
	return true
}

// specECDSASig is the accept condition documented on
// ECDSASignatureParsesBER/DER, written independently of btcec.
func specECDSASig(sig []byte, der bool) bool {
	L := len(sig)
	if L < 8 || (der && L > 72) {
		return false
	}
	if sig[0] != 0x30 {
		return false
	}
	tl := int(byte(sig[1] + 2))
	if tl < 8 || tl > L {
		return false
	}
	T := sig[:tl]
	if T[2] != 0x02 {
		return false
	}
	rLen := int(T[3])
	if rLen < 1 || rLen > len(T)-7 {
		return false
	}
	R := T[4 : 4+rLen]
	if !specScalar(R) || (der && !specCanonical(R)) {
		return false
	}
	if T[4+rLen] != 0x02 {
		return false
	}
	sLen := int(T[5+rLen])
	if sLen < 1 || sLen > len(T)-(6+rLen) {
		return false
	}
	S := T[6+rLen : 6+rLen+sLen]
	if !specScalar(S) || (der && !specCanonical(S)) {
		return false
	}
	return 6+rLen+sLen == len(T)
}

// randomInt returns a random big-endian integer encoding of the given length,
// biased towards boundary values.
func randomInt(rng *rand.Rand, l int) []byte {
	b := make([]byte, l)
	switch rng.Intn(6) {
	case 0:
		// all zero
	case 1:
		for i := range b {
			b[i] = 0xff
		}
	case 2:
		if l > 0 {
			b[0] = 0x80
		}
	case 3:
		rng.Read(b)
		if l > 1 {
			b[0] = 0
		}
	case 4:
		n := curveN.Bytes()
		if l >= 32 {
			copy(b[l-32:], n)
			// N, N-1 or N+1
			v := new(big.Int).SetBytes(b)
			v.Add(v, big.NewInt(int64(rng.Intn(3)-1)))
			if v.Sign() >= 0 && len(v.Bytes()) <= l {
				b = v.FillBytes(make([]byte, l))
			}
		} else {
			rng.Read(b)
		}
	default:
		rng.Read(b)
	}
	return b
}

// randomECDSASig builds a near-DER signature with random perturbations.
func randomECDSASig(rng *rand.Rand) []byte {
	r := randomInt(rng, 1+rng.Intn(34))
	s := randomInt(rng, 1+rng.Intn(34))
	sig := []byte{0x30, byte(4 + len(r) + len(s)), 0x02, byte(len(r))}
	sig = append(sig, r...)
	sig = append(sig, 0x02, byte(len(s)))
	sig = append(sig, s...)
	switch rng.Intn(8) {
	case 0:
		sig[rng.Intn(len(sig))] = byte(rng.Intn(256))
	case 1:
		sig = append(sig, byte(rng.Intn(256)))
	case 2:
		sig = sig[:rng.Intn(len(sig)+1)]
	case 3:
		sig[1] = byte(rng.Intn(256))
	case 4:
		sig[1] = byte(254 + rng.Intn(2))
	}
	return sig
}

// oldParseBER is the pre-BIP66 parser the spend path used before the lax
// port: btcec/v2/ecdsa.ParseSignature.  It returns (r, s) as 32-byte values.
func oldParseBER(sig []byte) (r, s [32]byte, ok bool) {
	p, err := ecdsa.ParseSignature(sig)
	if err != nil {
		return r, s, false
	}
	pr, ps := p.R(), p.S()
	return pr.Bytes(), ps.Bytes(), true
}

// TestECDSAOldBERStillAccepted checks that every signature the former BER
// path accepted (btcec's lax parser, whose documented conditions are
// specECDSASig) is still accepted, with the same (r, s), by the lax port.
func TestECDSAOldBERStillAccepted(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	accepted := 0
	for i := 0; i < 300000; i++ {
		sig := randomECDSASig(rng)
		r, s, ok := oldParseBER(sig)
		if ok != specECDSASig(sig, false) {
			t.Fatalf("%x: old parser %v disagrees with its spec", sig, ok)
		}
		if !ok {
			continue
		}
		accepted++
		p := parseDERLax(sig)
		if !p.parsed || p.r != r || p.s != s || !ECDSASignatureParses(sig) {
			t.Fatalf("%x: old BER (%x, %x), lax %+v", sig, r, s, p)
		}
	}
	if accepted < 10000 {
		t.Fatalf("only %d old-accepted signatures exercised", accepted)
	}
}

// specECDSAPubKey is the accept condition documented on ECDSAPubKeyParses.
func specECDSAPubKey(pk []byte) bool {
	onCurve := func(x, y *big.Int) bool {
		lhs := new(big.Int).Mul(y, y)
		lhs.Mod(lhs, curveP)
		rhs := new(big.Int).Exp(x, big.NewInt(3), curveP)
		rhs.Add(rhs, big.NewInt(7))
		rhs.Mod(rhs, curveP)
		return lhs.Cmp(rhs) == 0
	}
	switch {
	case len(pk) == 33 && (pk[0] == 0x02 || pk[0] == 0x03):
		x := new(big.Int).SetBytes(pk[1:33])
		if x.Cmp(curveP) >= 0 {
			return false
		}
		rhs := new(big.Int).Exp(x, big.NewInt(3), curveP)
		rhs.Add(rhs, big.NewInt(7))
		rhs.Mod(rhs, curveP)
		return new(big.Int).ModSqrt(rhs, curveP) != nil
	case len(pk) == 65 && (pk[0] == 0x04 || pk[0] == 0x06 ||
		pk[0] == 0x07):

		x := new(big.Int).SetBytes(pk[1:33])
		y := new(big.Int).SetBytes(pk[33:65])
		if x.Cmp(curveP) >= 0 || y.Cmp(curveP) >= 0 || !onCurve(x, y) {
			return false
		}
		if pk[0] == 0x06 && y.Bit(0) != 0 {
			return false
		}
		if pk[0] == 0x07 && y.Bit(0) != 1 {
			return false
		}
		return true
	}
	return false
}

// TestECDSAPubKeyParseSpec checks ECDSAPubKeyParses against its documented
// conditions on valid, perturbed and random keys of all encodings.
func TestECDSAPubKeyParseSpec(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	for i := 0; i < 20000; i++ {
		priv, _ := btcec.NewPrivateKey()
		pub := priv.PubKey()
		var pk []byte
		switch rng.Intn(5) {
		case 0:
			pk = pub.SerializeCompressed()
		case 1:
			pk = pub.SerializeUncompressed()
		case 2:
			pk = pub.SerializeUncompressed()
			pk[0] = 0x06 | (pk[64] & 1)
			if rng.Intn(2) == 0 {
				pk[0] ^= 1
			}
		case 3:
			l := []int{0, 1, 32, 33, 34, 64, 65, 66}[rng.Intn(8)]
			pk = make([]byte, l)
			rng.Read(pk)
		case 4:
			pk = pub.SerializeCompressed()
			if rng.Intn(2) == 0 {
				pk = pub.SerializeUncompressed()
			}
			pk[rng.Intn(len(pk))] ^= byte(1 << uint(rng.Intn(8)))
		}
		if rng.Intn(10) == 0 && len(pk) >= 33 {
			// x >= p.
			for j := 1; j < 33; j++ {
				pk[j] = 0xff
			}
		}
		got := ECDSAPubKeyParses(pk)
		_, err := btcec.ParsePubKey(pk)
		if got != (err == nil) {
			t.Fatalf("%x: wrapper %v, btcec err %v", pk, got, err)
		}
		if spec := specECDSAPubKey(pk); got != spec {
			t.Fatalf("%x: got %v, documented spec says %v", pk, got,
				spec)
		}
	}
}

// TestECDSAVerify checks ECDSAVerify against the former BER path (btcec
// parse + verify) on valid, high-S, corrupted and wrong-key signatures, and
// that lax-only re-encodings and the high-S twin of a valid signature verify.
func TestECDSAVerify(t *testing.T) {
	rng := rand.New(rand.NewSource(4))
	for i := 0; i < 3000; i++ {
		priv, _ := btcec.NewPrivateKey()
		other, _ := btcec.NewPrivateKey()
		var hash [32]byte
		rng.Read(hash[:])
		sig := ecdsa.Sign(priv, hash[:])
		raw := sig.Serialize()
		pk := priv.PubKey().SerializeCompressed()
		if rng.Intn(2) == 0 {
			pk = priv.PubKey().SerializeUncompressed()
		}

		r := sig.R()
		s := sig.S()
		hs := s
		hs.Negate()
		high := ecdsa.NewSignature(&r, &hs).Serialize()

		cases := [][3][]byte{
			{pk, raw, hash[:]},
			{other.PubKey().SerializeCompressed(), raw, hash[:]},
			{pk, high, hash[:]},
		}
		bad := append([]byte(nil), raw...)
		bad[rng.Intn(len(bad))] ^= 1
		cases = append(cases, [3][]byte{pk, bad, hash[:]})
		badHash := hash
		badHash[0] ^= 1
		cases = append(cases, [3][]byte{pk, raw, badHash[:]})

		for _, c := range cases {
			key, kerr := btcec.ParsePubKey(c[0])
			ps, serr := ecdsa.ParseSignature(c[1])
			if kerr != nil || serr != nil {
				continue
			}
			want := ps.Verify(c[2], key)
			if got := ECDSAVerify(c[0], c[1], c[2]); got != want {
				t.Fatalf("got %v want %v (old BER path)", got, want)
			}
		}
		if !ECDSAVerify(pk, raw, hash[:]) || !ECDSAVerify(pk, high, hash[:]) {
			t.Fatalf("valid signature or its high-S twin rejected")
		}

		// Lax-only re-encodings of the same (r, s) verify.
		rb, sb := r.Bytes(), s.Bytes()
		for _, enc := range laxReencodings(rng, rb[:], sb[:]) {
			if !ECDSAVerify(pk, enc, hash[:]) {
				t.Fatalf("lax re-encoding %x rejected", enc)
			}
			if _, _, ok := oldParseBER(enc); ok && !ECDSAVerify(pk, enc,
				hash[:]) {

				t.Fatalf("old-accepted encoding rejected")
			}
		}
	}
}

// highSValue reports whether a 64-byte signature has s >= n.
func highSValue(sig []byte) bool {
	return len(sig) == 64 &&
		new(big.Int).SetBytes(sig[32:]).Cmp(curveN) >= 0
}

// TestSchnorr checks the Schnorr wrappers, including exact error values.
func TestSchnorr(t *testing.T) {
	rng := rand.New(rand.NewSource(5))
	for i := 0; i < 3000; i++ {
		priv, _ := btcec.NewPrivateKey()
		var hash [32]byte
		rng.Read(hash[:])
		sig, err := schnorr.Sign(priv, hash[:])
		if err != nil {
			t.Fatal(err)
		}
		raw := sig.Serialize()
		pk := schnorr.SerializePubKey(priv.PubKey())

		keys := [][]byte{pk, nil, {}, make([]byte, 31),
			make([]byte, 32), bytes.Repeat([]byte{0xff}, 32)}
		k := make([]byte, 32)
		rng.Read(k)
		keys = append(keys, k)
		sigs := [][]byte{raw, nil, make([]byte, 63), make([]byte, 65)}
		highR := append([]byte(nil), raw...)
		copy(highR[:32], bytes.Repeat([]byte{0xff}, 32))
		highS := append([]byte(nil), raw...)
		// s + n: rejected (BIP 340: fail if s >= n).
		sv := new(big.Int).SetBytes(raw[32:])
		sv.Add(sv, curveN)
		if sv.BitLen() <= 256 {
			copy(highS[32:], sv.FillBytes(make([]byte, 32)))
		}
		flip := append([]byte(nil), raw...)
		flip[rng.Intn(64)] ^= 1
		sigs = append(sigs, highR, highS, flip)

		for _, key := range keys {
			_, wantErr := schnorr.ParsePubKey(key)
			if gotErr := SchnorrPubKeyParse(key); !reflect.DeepEqual(
				gotErr, wantErr) {

				t.Fatalf("key %x: err %v, want %v", key, gotErr,
					wantErr)
			}
			if (len(key) == 32) && wantErr == nil &&
				new(big.Int).SetBytes(key).Cmp(curveP) >= 0 {

				t.Fatalf("key >= p accepted")
			}
		}
		for _, s := range sigs {
			// The library's error, or - for a library that does
			// not range-check s (btcec/v2 < v2.5.1) - the s >= n
			// error btcec/v2.5.1 returns.
			_, wantErr := schnorr.ParseSignature(s)
			if wantErr == nil && highSValue(s) {
				wantErr = errSchnorrSTooBig
			}
			gotErr := SchnorrSignatureParse(s)
			if !reflect.DeepEqual(gotErr, wantErr) {
				t.Fatalf("sig %x: err %v, want %v", s, gotErr,
					wantErr)
			}
			spec := len(s) == 64 &&
				new(big.Int).SetBytes(s[:32]).Cmp(curveP) < 0 &&
				new(big.Int).SetBytes(s[32:]).Cmp(curveN) < 0
			if (gotErr == nil) != spec {
				t.Fatalf("sig %x: parse %v, spec %v", s, gotErr,
					spec)
			}
		}
		for _, key := range keys {
			for _, s := range sigs {
				var want bool
				pkObj, kerr := schnorr.ParsePubKey(key)
				sObj, serr := schnorr.ParseSignature(s)
				if kerr == nil && serr == nil && !highSValue(s) {
					want = sObj.Verify(hash[:], pkObj)
				}
				if got := SchnorrVerify(key, s, hash[:]); got != want {
					t.Fatalf("verify mismatch")
				}
			}
		}
		if !SchnorrVerify(pk, raw, hash[:]) {
			t.Fatalf("valid signature rejected")
		}
		if SchnorrVerify(pk, raw, hash[:31]) {
			t.Fatalf("31-byte message accepted")
		}
	}
}

// TestScalarBelowOrder checks the range check as a pure function of 32 bytes
// against math/big on boundary and random values.
func TestScalarBelowOrder(t *testing.T) {
	one := big.NewInt(1)
	enc := func(v *big.Int) []byte { return v.FillBytes(make([]byte, 32)) }
	max := new(big.Int).Sub(new(big.Int).Lsh(one, 256), one)
	cases := []struct {
		v    *big.Int
		want bool
	}{
		{big.NewInt(0), true},
		{big.NewInt(1), true},
		{new(big.Int).Sub(curveN, one), true},
		{new(big.Int).Set(curveN), false},
		{new(big.Int).Add(curveN, one), false},
		{max, false},
		{new(big.Int).Sub(curveP, one), false},
	}
	for _, c := range cases {
		if got := ScalarBelowOrder(enc(c.v)); got != c.want {
			t.Fatalf("ScalarBelowOrder(%x) = %v, want %v", enc(c.v),
				got, c.want)
		}
	}
	for _, l := range []int{0, 31, 33} {
		if ScalarBelowOrder(make([]byte, l)) {
			t.Fatalf("length %d accepted", l)
		}
	}
	rng := rand.New(rand.NewSource(14))
	for i := 0; i < 200000; i++ {
		b := make([]byte, 32)
		rng.Read(b)
		if i%2 == 0 {
			// Share a long prefix with n.
			k := rng.Intn(33)
			copy(b, curveN.Bytes()[:k])
		}
		want := new(big.Int).SetBytes(b).Cmp(curveN) < 0
		if ScalarBelowOrder(b) != want {
			t.Fatalf("ScalarBelowOrder(%x) != %v", b, want)
		}
	}
}

// TestSchnorrRejectsHighS checks that s >= n is rejected at parse and at
// verify, that s = n-1 passes the range check, and that for valid signatures
// (r, s) every encoding with s replaced by a value >= n is rejected.
func TestSchnorrRejectsHighS(t *testing.T) {
	one := big.NewInt(1)
	max := new(big.Int).Sub(new(big.Int).Lsh(one, 256), one)
	highs := []*big.Int{new(big.Int).Set(curveN),
		new(big.Int).Add(curveN, one), max}

	rng := rand.New(rand.NewSource(15))
	for i := 0; i < 200; i++ {
		priv, _ := btcec.NewPrivateKey()
		var hash [32]byte
		rng.Read(hash[:])
		sig, err := schnorr.Sign(priv, hash[:])
		if err != nil {
			t.Fatal(err)
		}
		raw := sig.Serialize()
		pk := schnorr.SerializePubKey(priv.PubKey())
		if SchnorrSignatureParse(raw) != nil || !SchnorrVerify(pk, raw, hash[:]) {
			t.Fatalf("valid signature rejected")
		}

		// Random values in [n, 2^256) as well as the boundaries.
		vals := append([]*big.Int(nil), highs...)
		gap := new(big.Int).Sub(new(big.Int).Lsh(one, 256), curveN)
		vals = append(vals, new(big.Int).Add(curveN,
			new(big.Int).Rand(rng, gap)))
		for _, v := range vals {
			bad := append([]byte(nil), raw...)
			copy(bad[32:], v.FillBytes(make([]byte, 32)))
			err := SchnorrSignatureParse(bad)
			if err == nil || !reflect.DeepEqual(err, errSchnorrSTooBig) {
				t.Fatalf("s=%x: parse err %v", bad[32:], err)
			}
			if SchnorrVerify(pk, bad, hash[:]) {
				t.Fatalf("s=%x: verified", bad[32:])
			}
		}

		// s = n-1 passes the range check (the signature itself is
		// then just wrong).
		edge := append([]byte(nil), raw...)
		copy(edge[32:], new(big.Int).Sub(curveN, one).FillBytes(
			make([]byte, 32)))
		if err := SchnorrSignatureParse(edge); err != nil {
			t.Fatalf("s = n-1 rejected at parse: %v", err)
		}
	}
}

// TestTaprootTweakRange checks BIP 341's "if t >= n: fail" on raw tweak
// values: n-1 and other in-range values compute an output key (equal to
// P + t*G computed directly), n, n+1 and 2^256-1 are rejected, and
// TapTweakHash is the tagged hash of internalKey || merkleRoot.
func TestTaprootTweakRange(t *testing.T) {
	one := big.NewInt(1)
	max := new(big.Int).Sub(new(big.Int).Lsh(one, 256), one)
	enc := func(v *big.Int) (b [32]byte) {
		v.FillBytes(b[:])
		return b
	}

	rng := rand.New(rand.NewSource(16))
	for i := 0; i < 50; i++ {
		priv, _ := btcec.NewPrivateKey()
		x := schnorr.SerializePubKey(priv.PubKey())

		for _, v := range []*big.Int{new(big.Int).Set(curveN),
			new(big.Int).Add(curveN, one), max} {

			_, _, err := taprootOutputKeyFromTweak(x, enc(v))
			if err != ErrTapTweakOutOfRange {
				t.Fatalf("tweak %x: err %v", enc(v), err)
			}
		}

		tweaks := []*big.Int{new(big.Int).Sub(curveN, one), big.NewInt(1),
			new(big.Int).Rand(rng, curveN)}
		for _, v := range tweaks {
			got, odd, err := taprootOutputKeyFromTweak(x, enc(v))
			if err != nil {
				t.Fatalf("tweak %x rejected: %v", enc(v), err)
			}
			// Q = P + t*G with P the even-y lift of x.
			p, _ := schnorr.ParsePubKey(x)
			var tk btcec.ModNScalar
			tb := enc(v)
			tk.SetBytes(&tb)
			var pj, tg, q btcec.JacobianPoint
			p.AsJacobian(&pj)
			btcec.ScalarBaseMultNonConst(&tk, &tg)
			btcec.AddNonConst(&pj, &tg, &q)
			q.ToAffine()
			want := btcec.NewPublicKey(&q.X, &q.Y)
			if !bytes.Equal(got[:], schnorr.SerializePubKey(want)) ||
				odd != (want.SerializeCompressed()[0] == 0x03) {

				t.Fatalf("tweak %x: wrong output key", enc(v))
			}
		}

		root := make([]byte, 32)
		rng.Read(root)
		h := TapTweakHash(x, root)
		if h != *chainhash.TaggedHash(chainhash.TagTapTweak, x, root) {
			t.Fatalf("TapTweakHash mismatch")
		}
		// Real tweaks are (overwhelmingly) in range and accepted.
		if _, _, err := TaprootOutputKey(x, root); err != nil {
			t.Fatalf("TaprootOutputKey: %v", err)
		}
	}
}

// TestTaprootTweakInfinity constructs Q = P + t*G = O directly: with
// P = d*G (even y) and t = n - d the tweaked point is infinity and must be
// rejected with ErrTapTweakInfinity, while t = n - d +/- 1 succeed.
func TestTaprootTweakInfinity(t *testing.T) {
	enc := func(v *big.Int) (b [32]byte) {
		v.FillBytes(b[:])
		return b
	}
	_, gen := btcec.PrivKeyFromBytes([]byte{1})
	xG := schnorr.SerializePubKey(gen)
	for i := 0; i < 50; i++ {
		priv, _ := btcec.NewPrivateKey()
		db := priv.Key.Bytes()
		d := new(big.Int).SetBytes(db[:])
		if priv.PubKey().SerializeCompressed()[0] == 0x03 {
			// lift_x picks the even-y point, i.e. (n - d)*G.
			d.Sub(curveN, d)
		}
		x := schnorr.SerializePubKey(priv.PubKey())

		tInf := new(big.Int).Sub(curveN, d)
		_, _, err := taprootOutputKeyFromTweak(x, enc(tInf))
		if err != ErrTapTweakInfinity {
			t.Fatalf("t = n - d: err %v, want ErrTapTweakInfinity", err)
		}
		for _, delta := range []int64{-1, 1} {
			tv := new(big.Int).Add(tInf, big.NewInt(delta))
			if tv.Sign() <= 0 || tv.Cmp(curveN) >= 0 {
				continue
			}
			key, _, err := taprootOutputKeyFromTweak(x, enc(tv))
			if err != nil {
				t.Fatalf("t = n - d %+d: %v", delta, err)
			}
			// (n - d + delta)*G + d*G = delta*G = +/-G, whose x
			// coordinate is x(G).
			if !bytes.Equal(key[:], xG) {
				t.Fatalf("t = n - d %+d: key %x, want x(G) %x",
					delta, key, xG)
			}
		}
	}
}
