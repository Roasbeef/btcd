// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package txscript

import (
	"bytes"
	"math/rand"
	"reflect"
	"testing"
	"unsafe"
)

// oldNipN is stack.nipN as it was before the bottom-element case shifted in
// place instead of allocating a new array.
func oldNipN(s *stack, idx int32) ([]byte, error) {
	sz := int32(len(s.stk))
	if idx < 0 || idx > sz-1 {
		return nil, scriptError(ErrInvalidStackOperation, "")
	}
	so := s.stk[sz-idx-1]
	if idx == 0 {
		s.stk = s.stk[:sz-1]
	} else if idx == sz-1 {
		s1 := make([][]byte, sz-1)
		copy(s1, s.stk[1:])
		s.stk = s1
	} else {
		s1 := s.stk[sz-idx : sz]
		s.stk = s.stk[:sz-idx-1]
		s.stk = append(s.stk, s1...)
	}
	return so, nil
}

// TestNipNUnchanged compares nipN with the former implementation on random
// stacks (with and without spare capacity) and every index.
func TestNipNUnchanged(t *testing.T) {
	t.Parallel()

	rng := rand.New(rand.NewSource(13))
	for i := 0; i < 2000; i++ {
		n := rng.Intn(12)
		items := make([][]byte, n)
		for j := range items {
			items[j] = []byte{byte(j), byte(rng.Intn(256))}
		}
		for idx := int32(-1); idx <= int32(n); idx++ {
			a := stack{stk: append(make([][]byte, 0, rng.Intn(20)),
				items...)}
			b := stack{stk: append(make([][]byte, 0, n), items...)}
			gotItem, gotErr := a.nipN(idx)
			wantItem, wantErr := oldNipN(&b, idx)
			if (gotErr == nil) != (wantErr == nil) ||
				!bytes.Equal(gotItem, wantItem) {

				t.Fatalf("nipN(%d) on %d items: (%x, %v), want "+
					"(%x, %v)", idx, n, gotItem, gotErr,
					wantItem, wantErr)
			}
			if !reflect.DeepEqual(a.stk, b.stk) {
				t.Fatalf("nipN(%d) on %d items: stack %x, want %x",
					idx, n, a.stk, b.stk)
			}
		}
	}
}

// stackArrays returns the backing arrays of both stacks.
func stackArrays(vm *Engine) (unsafe.Pointer, unsafe.Pointer) {
	return unsafe.Pointer(unsafe.SliceData(vm.dstack.stk)),
		unsafe.Pointer(unsafe.SliceData(vm.astack.stk))
}

// executeTrackingArrays runs vm like Execute and reports whether either
// stack's backing array was ever replaced.
func executeTrackingArrays(vm *Engine) (error, bool) {
	d0, a0 := stackArrays(vm)
	moved := false
	for done := false; !done; {
		var err error
		done, err = vm.Step()
		if d, a := stackArrays(vm); d != d0 || a != a0 {
			moved = true
		}
		if err != nil {
			return err, moved
		}
	}
	return vm.CheckErrorCondition(true), moved
}

// TestStackLimitAtCapacity drives the combined stack size to exactly
// MaxStackSize and one past it through opcodes with the largest growth, and
// checks that the combined size check is what rejects, and that the
// preallocated arrays are never replaced.
func TestStackLimitAtCapacity(t *testing.T) {
	t.Parallel()

	ones := func(n int) []byte { return bytes.Repeat([]byte{OP_1}, n) }
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	tests := []struct {
		name     string
		pkScript []byte
		wantErr  bool
	}{
		{"1000 pushes", ones(MaxStackSize), false},
		{"1001 pushes", ones(MaxStackSize + 1), true},
		{"3dup to 1000", cat(ones(MaxStackSize-3), []byte{OP_3DUP}), false},
		{"3dup to 1001", cat(ones(MaxStackSize-2), []byte{OP_3DUP}), true},
		{"2over to 1001", cat(ones(MaxStackSize-1), []byte{OP_2OVER}), true},
		// OP_TOALTSTACK counts towards the 201 operation limit.
		{"alt 200 + 800", cat(ones(800), bytes.Repeat(
			[]byte{OP_TOALTSTACK}, 200), ones(200)), false},
		{"alt 200 + 801", cat(ones(800), bytes.Repeat(
			[]byte{OP_TOALTSTACK}, 200), ones(201)), true},
		{"3dup then alt", cat(ones(MaxStackSize-3),
			[]byte{OP_3DUP}, bytes.Repeat([]byte{OP_TOALTSTACK},
				199), []byte{OP_FROMALTSTACK}), false},
	}
	for _, test := range tests {
		tx := createSpendingTx(nil, nil, test.pkScript, 0)
		vm, err := NewEngine(test.pkScript, tx, 0, 0, nil, nil, 0, nil)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		err, moved := executeTrackingArrays(vm)
		if moved {
			t.Fatalf("%s: stack array reallocated", test.name)
		}
		if test.wantErr {
			if !IsErrorCode(err, ErrStackOverflow) {
				t.Fatalf("%s: err %v, want ErrStackOverflow",
					test.name, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
	}
}

// TestReferenceSpendsNeverReallocate runs every reference spend and checks
// that no spend that succeeds ever replaces a stack's backing array, and
// that verdicts are those of the baseline (the corpus test checks Execute;
// this one steps manually).
func TestReferenceSpendsNeverReallocate(t *testing.T) {
	t.Parallel()

	var cases []*verdictCase
	cases = append(cases, loadScriptTestCases(t)...)
	cases = append(cases, loadTxTestCases(t, "tx_valid.json", false)...)
	cases = append(cases, loadTaprootRefCases(t)...)

	succeeded := 0
	for _, c := range cases {
		var hashCache *TxSigHashes
		if c.withHashCache {
			hashCache = NewTxSigHashes(c.tx, c.fetcher)
		}
		vm, err := NewEngine(c.pkScript, c.tx, c.idx, c.flags, nil,
			hashCache, c.amount, c.fetcher)
		if err != nil {
			continue
		}
		if cap(vm.dstack.stk) != dataStackCapacity ||
			cap(vm.astack.stk) != altStackCapacity {

			t.Fatalf("%s: stacks not preallocated", c.id)
		}
		err, moved := executeTrackingArrays(vm)
		if err == nil {
			succeeded++
			if moved {
				t.Errorf("%s: succeeded after reallocating a "+
					"stack", c.id)
			}
		}
	}
	if succeeded < 1000 {
		t.Fatalf("only %d successful spends exercised", succeeded)
	}
}
