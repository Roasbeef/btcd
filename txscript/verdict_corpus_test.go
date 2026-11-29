// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package txscript

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
)

// The verdict corpus pins the exact outcome of every script spend in the
// Bitcoin Core reference vectors (script_tests.json, tx_valid.json,
// tx_invalid.json and the taproot-ref functional vectors) as produced by the
// unmodified engine at btcd v0.26.0 (commit 280d4d2).  It is stricter than
// the reference tests themselves, which accept any of several error codes or
// any failure: here each spend must yield the same verdict - success, the
// same ErrorCode, or the same non-script error value - and must do so with
// every engine configuration (no caches, a cold and a warm signature cache,
// a precomputed sighash midstate, and the debug engine).

// writeVerdicts regenerates the golden verdict file.  It must only be run
// against the baseline engine:
//
//	go test -run TestVerdictCorpus -write-verdicts
var writeVerdicts = flag.Bool("write-verdicts", false,
	"regenerate testdata/verdicts.txt.gz from the current engine")

const verdictFile = "testdata/verdicts.txt.gz"

// verdictCase is one script spend: input idx of tx spending prevOut.
type verdictCase struct {
	id       string
	tx       *wire.MsgTx
	idx      int
	pkScript []byte
	amount   int64
	flags    ScriptFlags
	fetcher  PrevOutputFetcher

	// withHashCache is set for cases whose reference harness passes a
	// precomputed TxSigHashes (taproot-ref); those never run without one.
	withHashCache bool
}

// verdictOf renders the outcome of a spend.
func verdictOf(err error) string {
	switch e := err.(type) {
	case nil:
		return "ok"
	case Error:
		return "E:" + e.ErrorCode.String()
	default:
		return fmt.Sprintf("X:%T:%v", err, err)
	}
}

// runVerdict creates and executes an engine for the case and returns its
// verdict.  Panics are reported as a verdict so a changed panic is caught.
func runVerdict(c *verdictCase, sigCache *SigCache, hashCache *TxSigHashes,
	debug bool) (verdict string) {

	defer func() {
		if r := recover(); r != nil {
			verdict = "panic"
		}
	}()

	var (
		vm  *Engine
		err error
	)
	if debug {
		vm, err = NewDebugEngine(c.pkScript, c.tx, c.idx, c.flags,
			sigCache, hashCache, c.amount, c.fetcher,
			func(*StepInfo) error { return nil })
	} else {
		vm, err = NewEngine(c.pkScript, c.tx, c.idx, c.flags,
			sigCache, hashCache, c.amount, c.fetcher)
	}
	if err != nil {
		return "new:" + verdictOf(err)
	}
	return verdictOf(vm.Execute())
}

// verdictModes runs every engine configuration for c and returns the verdicts
// by mode name.
func verdictModes(c *verdictCase) map[string]string {
	var hashCache *TxSigHashes
	if c.withHashCache {
		hashCache = NewTxSigHashes(c.tx, c.fetcher)
	}

	modes := make(map[string]string)
	modes["plain"] = runVerdict(c, nil, hashCache, false)
	modes["debug"] = runVerdict(c, nil, hashCache, true)

	cold := NewSigCache(100)
	modes["cache-cold"] = runVerdict(c, cold, hashCache, false)
	modes["cache-warm"] = runVerdict(c, cold, hashCache, false)

	if !c.withHashCache {
		pre := NewTxSigHashes(c.tx, c.fetcher)
		modes["hashcache"] = runVerdict(c, nil, pre, false)
	}
	return modes
}

// loadScriptTestCases builds the cases of script_tests.json exactly as
// testScripts does.
func loadScriptTestCases(t *testing.T) []*verdictCase {
	file, err := os.ReadFile("data/script_tests.json")
	if err != nil {
		t.Fatal(err)
	}
	var tests [][]interface{}
	if err := json.Unmarshal(file, &tests); err != nil {
		t.Fatal(err)
	}

	var cases []*verdictCase
	for i, test := range tests {
		if len(test) == 1 || hasTaprootScriptTest(test) {
			continue
		}

		var (
			witness  wire.TxWitness
			inputAmt int64
		)
		witnessOffset := scriptTestWitnessOffset(test)
		if witnessOffset != 0 {
			witnessData := test[0].([]interface{})
			witness, err = parseWitnessStack(
				witnessData[:len(witnessData)-1],
			)
			if err != nil {
				t.Fatalf("script test %d: %v", i, err)
			}
			inputAmt, err = newAmount(
				witnessData[len(witnessData)-1].(float64),
			)
			if err != nil {
				t.Fatalf("script test %d: %v", i, err)
			}
		}

		scriptSig, err := parseShortForm(
			test[witnessOffset+scriptTestSigScriptOffset].(string),
		)
		if err != nil {
			t.Fatalf("script test %d: %v", i, err)
		}
		scriptPubKey, err := parseShortForm(
			test[witnessOffset+scriptTestPkScriptOffset].(string),
		)
		if err != nil {
			t.Fatalf("script test %d: %v", i, err)
		}
		flags, err := parseScriptFlags(
			test[witnessOffset+scriptTestFlagsOffset].(string),
		)
		if err != nil {
			t.Fatalf("script test %d: %v", i, err)
		}

		tx := createSpendingTx(witness, scriptSig, scriptPubKey,
			inputAmt)
		cases = append(cases, &verdictCase{
			id:       fmt.Sprintf("script_tests/%d", i),
			tx:       tx,
			pkScript: scriptPubKey,
			amount:   inputAmt,
			flags:    flags,
			fetcher: NewCannedPrevOutputFetcher(
				scriptPubKey, inputAmt,
			),
		})
	}
	return cases
}

// loadTxTestCases builds one case per input of every transaction in
// tx_valid.json or tx_invalid.json (all inputs, not just up to the first
// failure), skipping transactions the harness rejects on sanity grounds.
func loadTxTestCases(t *testing.T, name string, invalid bool) []*verdictCase {
	file, err := os.ReadFile("data/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var tests [][]interface{}
	if err := json.Unmarshal(file, &tests); err != nil {
		t.Fatal(err)
	}

	var cases []*verdictCase
	for i, test := range tests {
		inputs, ok := test[0].([]interface{})
		if !ok {
			continue
		}
		serializedTx, err := hex.DecodeString(test[1].(string))
		if err != nil {
			t.Fatalf("%s %d: %v", name, i, err)
		}
		tx, err := newTxFromBytes(serializedTx)
		if err != nil {
			t.Fatalf("%s %d: %v", name, i, err)
		}

		var flags ScriptFlags
		if invalid {
			var badTx bool
			flags, badTx, err = parseTxInvalidTestFlags(
				test[2].(string),
			)
			if badTx {
				continue
			}
		} else {
			flags, err = parseTxValidTestFlags(test[2].(string))
		}
		if err != nil {
			t.Fatalf("%s %d: %v", name, i, err)
		}

		fetcher := NewMultiPrevOutFetcher(nil)
		for _, iinput := range inputs {
			input := iinput.([]interface{})
			prevhash, err := chainhash.NewHashFromStr(
				input[0].(string),
			)
			if err != nil {
				t.Fatalf("%s %d: %v", name, i, err)
			}
			idx := testVecF64ToUint32(input[1].(float64))
			script, err := parseShortForm(input[2].(string))
			if err != nil {
				t.Fatalf("%s %d: %v", name, i, err)
			}
			var value float64
			if len(input) == 4 {
				value = input[3].(float64)
			}
			fetcher.AddPrevOut(*wire.NewOutPoint(prevhash, idx),
				&wire.TxOut{Value: int64(value), PkScript: script})
		}

		for k, txin := range tx.TxIn {
			prevOut := fetcher.FetchPrevOutput(txin.PreviousOutPoint)
			if prevOut == nil {
				continue
			}
			cases = append(cases, &verdictCase{
				id:       fmt.Sprintf("%s/%d/%d", name, i, k),
				tx:       tx,
				idx:      k,
				pkScript: prevOut.PkScript,
				amount:   prevOut.Value,
				flags:    flags,
				fetcher:  fetcher,
			})
		}
	}
	return cases
}

// loadTaprootRefCases builds the success and failure spends of every
// taproot-ref vector exactly as executeTaprootRefTest does.
func loadTaprootRefCases(t *testing.T) []*verdictCase {
	var cases []*verdictCase
	err := filepath.Walk("data/taproot-ref", func(path string,
		info fs.FileInfo, walkErr error) error {

		if walkErr != nil || info.IsDir() {
			return walkErr
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		raw = bytes.TrimSuffix(raw, []byte(",\n"))
		var tc taprootJsonTest
		if err := json.Unmarshal(raw, &tc); err != nil {
			return err
		}
		flags, err := parseScriptFlags(tc.Flags)
		if err != nil {
			return err
		}

		build := func(kind string, w *inputWitness) error {
			txBytes, err := hex.DecodeString(tc.Tx)
			if err != nil {
				return err
			}
			tx, err := newTxFromBytes(txBytes)
			if err != nil {
				return err
			}
			fetcher := NewMultiPrevOutFetcher(nil)
			var prevOut wire.TxOut
			for i, s := range tc.Prevouts {
				b, err := hex.DecodeString(s)
				if err != nil {
					return err
				}
				var txOut wire.TxOut
				err = wire.ReadTxOut(bytes.NewReader(b), 0, 0,
					&txOut)
				if err != nil {
					return err
				}
				fetcher.AddPrevOut(tx.TxIn[i].PreviousOutPoint,
					&txOut)
				if i == tc.Index {
					prevOut = txOut
				}
			}
			in := tx.TxIn[tc.Index]
			in.SignatureScript, err = hex.DecodeString(w.ScriptSig)
			if err != nil {
				return err
			}
			var witness [][]byte
			for _, s := range w.Witness {
				e, err := hex.DecodeString(s)
				if err != nil {
					return err
				}
				witness = append(witness, e)
			}
			in.Witness = witness

			cases = append(cases, &verdictCase{
				id: "taproot-ref/" + filepath.Base(path) +
					"/" + kind,
				tx:            tx,
				idx:           tc.Index,
				pkScript:      prevOut.PkScript,
				amount:        prevOut.Value,
				flags:         flags,
				fetcher:       fetcher,
				withHashCache: true,
			})
			return nil
		}
		if tc.Success != nil {
			if err := build("success", tc.Success); err != nil {
				return err
			}
		}
		if tc.Failure != nil {
			if err := build("failure", tc.Failure); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return cases
}

// TestVerdictCorpus checks every reference spend, in every engine
// configuration, against the verdicts the baseline engine produced.
func TestVerdictCorpus(t *testing.T) {
	t.Parallel()

	var cases []*verdictCase
	cases = append(cases, loadScriptTestCases(t)...)
	cases = append(cases, loadTxTestCases(t, "tx_valid.json", false)...)
	cases = append(cases, loadTxTestCases(t, "tx_invalid.json", true)...)
	cases = append(cases, loadTaprootRefCases(t)...)
	sort.Slice(cases, func(i, j int) bool { return cases[i].id < cases[j].id })

	got := make(map[string]string, len(cases))
	var out bytes.Buffer
	for _, c := range cases {
		modes := verdictModes(c)
		plain := modes["plain"]
		for mode, v := range modes {
			if v != plain {
				t.Errorf("%s: mode %s verdict %q differs from "+
					"plain %q", c.id, mode, v, plain)
			}
		}
		if _, dup := got[c.id]; dup {
			t.Fatalf("duplicate case id %s", c.id)
		}
		got[c.id] = plain
		fmt.Fprintf(&out, "%s\t%s\n", c.id, plain)
	}

	if *writeVerdicts {
		var gz bytes.Buffer
		w := gzip.NewWriter(&gz)
		w.Write(out.Bytes())
		w.Close()
		if err := os.MkdirAll("testdata", 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(verdictFile, gz.Bytes(), 0644); err != nil {
			t.Fatal(err)
		}
	}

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
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		id, v, ok := strings.Cut(sc.Text(), "\t")
		if !ok {
			t.Fatalf("bad golden line %q", sc.Text())
		}
		want[id] = v
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}

	if len(want) != len(got) {
		t.Errorf("golden has %d cases, corpus has %d", len(want),
			len(got))
	}
	mismatches := 0
	for id, v := range got {
		if w, ok := want[id]; !ok {
			t.Errorf("%s: not in golden", id)
		} else if w != v {
			mismatches++
			if mismatches <= 50 {
				t.Errorf("%s: verdict %q, baseline %q", id, v, w)
			}
		}
	}
	if mismatches > 0 {
		t.Errorf("%d verdicts differ from the baseline", mismatches)
	}
	t.Logf("%d spends checked against the baseline", len(got))
}
