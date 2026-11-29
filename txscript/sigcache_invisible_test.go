// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package txscript

import (
	"bufio"
	"compress/gzip"
	"math/rand"
	"os"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// randomSigChecks builds valid and invalid ECDSA (BER and DER parser) and
// Schnorr checks, several of them over shared sighashes and keys so that
// cache keys collide on one or two of their three components.
func randomSigChecks(t *testing.T, rng *rand.Rand, n int) []*sigCheck {
	var privs []*btcec.PrivateKey
	for i := 0; i < 4; i++ {
		p, err := btcec.NewPrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		privs = append(privs, p)
	}
	hashes := make([][]byte, 4)
	for i := range hashes {
		hashes[i] = make([]byte, 32)
		rng.Read(hashes[i])
	}

	var checks []*sigCheck
	for len(checks) < n {
		priv := privs[rng.Intn(len(privs))]
		hash := hashes[rng.Intn(len(hashes))]
		verifyHash := hash
		if rng.Intn(4) == 0 {
			verifyHash = hashes[rng.Intn(len(hashes))]
		}
		pub := privs[rng.Intn(len(privs))].PubKey()
		if rng.Intn(2) == 0 {
			pub = priv.PubKey()
		}

		if rng.Intn(2) == 0 {
			sig := ecdsa.Sign(priv, hash).Serialize()
			if rng.Intn(5) == 0 {
				sig[len(sig)-1] ^= 1
			}
			pk := pub.SerializeCompressed()
			if rng.Intn(3) == 0 {
				pk = pub.SerializeUncompressed()
			}
			checks = append(checks, &sigCheck{
				kind:     ecdsaSigCheckKind(rng.Intn(2) == 0),
				pubKey:   pk,
				sig:      sig,
				cacheSig: sig,
				sigHash:  verifyHash,
			})
			continue
		}

		s, err := schnorr.Sign(priv, hash)
		if err != nil {
			t.Fatal(err)
		}
		sig := s.Serialize()
		if rng.Intn(5) == 0 {
			sig[0] ^= 1
		}
		// As in the engine, the cache key is the witness signature:
		// the 64-byte signature, optionally followed by a sighash
		// type byte.
		full := sig
		if rng.Intn(2) == 0 {
			full = append(append([]byte(nil), sig...), byte(SigHashAll))
		}
		checks = append(checks, &sigCheck{
			kind:     sigCheckSchnorr,
			pubKey:   schnorr.SerializePubKey(pub),
			sig:      sig,
			cacheSig: full,
			sigHash:  verifyHash,
		})
	}
	return checks
}

// TestSigCacheHitsInvisible checks that a cache populated only by the engine
// never changes a verdict: over random sequences of checks, with small caches
// that evict, checkSignature always returns the cache-free verifySigCheck.
func TestSigCacheHitsInvisible(t *testing.T) {
	t.Parallel()

	rng := rand.New(rand.NewSource(11))
	checks := randomSigChecks(t, rng, 400)
	want := make([]bool, len(checks))
	valid := 0
	for i, c := range checks {
		want[i] = verifySigCheck(c)
		if want[i] {
			valid++
		}
		if checkSignature(nil, c) != want[i] {
			t.Fatalf("nil cache changed verdict")
		}
	}
	if valid == 0 || valid == len(checks) {
		t.Fatalf("degenerate check set: %d/%d valid", valid, len(checks))
	}

	hits := 0
	for _, size := range []uint{0, 1, 3, 20, 1000} {
		cache := NewSigCache(size)
		for round := 0; round < 3000; round++ {
			i := rng.Intn(len(checks))
			c := checks[i]
			var sh [32]byte
			copy(sh[:], c.sigHash)
			if cache.Exists(sh, c.cacheSig, c.pubKey) {
				hits++
			}
			if got := checkSignature(cache, c); got != want[i] {
				t.Fatalf("cache size %d: check %d verdict %v, "+
					"cache-free %v", size, i, got, want[i])
			}
		}
	}
	if hits == 0 {
		t.Fatalf("no cache hits exercised")
	}
}

// TestVerdictCorpusSharedCache runs the whole reference corpus twice, in a
// random order, through one small shared SigCache (so entries from unrelated
// spends are present, hit, and get evicted) and requires the baseline
// verdicts.
func TestVerdictCorpusSharedCache(t *testing.T) {
	t.Parallel()

	var cases []*verdictCase
	cases = append(cases, loadScriptTestCases(t)...)
	cases = append(cases, loadTxTestCases(t, "tx_valid.json", false)...)
	cases = append(cases, loadTxTestCases(t, "tx_invalid.json", true)...)
	cases = append(cases, loadTaprootRefCases(t)...)

	f, err := os.Open(verdictFile)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	want := make(map[string]string)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		id, v, _ := strings.Cut(sc.Text(), "\t")
		want[id] = v
	}

	rng := rand.New(rand.NewSource(12))
	cache := NewSigCache(50)
	for pass := 0; pass < 2; pass++ {
		rng.Shuffle(len(cases), func(i, j int) {
			cases[i], cases[j] = cases[j], cases[i]
		})
		for _, c := range cases {
			var hashCache *TxSigHashes
			if c.withHashCache {
				hashCache = NewTxSigHashes(c.tx, c.fetcher)
			}
			got := runVerdict(c, cache, hashCache, false)
			if got != want[c.id] {
				t.Errorf("pass %d %s: verdict %q, baseline %q",
					pass, c.id, got, want[c.id])
			}
		}
	}
}
