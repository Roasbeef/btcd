// Copyright (c) 2013-2017 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package blockchain

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/txscript/v2"
)

// TestCheckBlockScripts ensures that validating the all of the scripts in a
// known-good block doesn't return an error.
func TestCheckBlockScripts(t *testing.T) {
	testBlockNum := 277647
	blockDataFile := fmt.Sprintf("%d.dat.bz2", testBlockNum)
	blocks, err := loadBlocks(blockDataFile)
	if err != nil {
		t.Errorf("Error loading file: %v\n", err)
		return
	}
	if len(blocks) > 1 {
		t.Errorf("The test block file must only have one block in it")
		return
	}
	if len(blocks) == 0 {
		t.Errorf("The test block file may not be empty")
		return
	}

	storeDataFile := fmt.Sprintf("%d.utxostore.bz2", testBlockNum)
	view, err := loadUtxoView(storeDataFile)
	if err != nil {
		t.Errorf("Error loading txstore: %v\n", err)
		return
	}

	scriptFlags := txscript.ScriptBip16
	err = checkBlockScripts(blocks[0], view, scriptFlags, nil, nil)
	if err != nil {
		t.Errorf("Transaction script validation failed: %v\n", err)
		return
	}
}

// TestValidateInput checks the per-input check the validator goroutines run:
// every input of a known-good block validates, an input whose output is not
// in the view fails with ErrMissingTxOut, and an input whose output script
// does not accept its signature script fails with ErrScriptValidation, each
// with the description the validator has always reported.
func TestValidateInput(t *testing.T) {
	testBlockNum := 277647
	blocks, err := loadBlocks(fmt.Sprintf("%d.dat.bz2", testBlockNum))
	if err != nil {
		t.Fatalf("Error loading file: %v", err)
	}
	view, err := loadUtxoView(fmt.Sprintf("%d.utxostore.bz2", testBlockNum))
	if err != nil {
		t.Fatalf("Error loading txstore: %v", err)
	}
	flags := txscript.ScriptBip16

	var first *txValidateItem
	for _, tx := range blocks[0].Transactions() {
		for txInIdx, txIn := range tx.MsgTx().TxIn {
			if txIn.PreviousOutPoint.Index == math.MaxUint32 {
				continue
			}
			txVI := &txValidateItem{
				txInIndex: txInIdx,
				txIn:      txIn,
				tx:        tx,
			}
			if first == nil {
				first = txVI
			}
			if err := validateInput(txVI, view, flags, nil); err != nil {
				t.Fatalf("input %v:%d: %v", tx.Hash(), txInIdx, err)
			}
		}
	}
	if first == nil {
		t.Fatalf("the test block has no inputs to validate")
	}

	// An input whose output is not in the view.
	op := first.txIn.PreviousOutPoint
	entry := view.LookupEntry(op)
	view.RemoveEntry(op)
	err = validateInput(first, view, flags, nil)
	wantMissing := fmt.Sprintf("unable to find unspent output %v "+
		"referenced from transaction %s:%d", op, first.tx.Hash(),
		first.txInIndex)
	var rerr RuleError
	if !errors.As(err, &rerr) || rerr.ErrorCode != ErrMissingTxOut ||
		rerr.Description != wantMissing {

		t.Fatalf("missing output: got %v, want %v", err, wantMissing)
	}

	// An input whose output script is OP_FALSE.
	falseEntry := entry.Clone()
	falseEntry.pkScript = []byte{txscript.OP_FALSE}
	view.entries[op] = falseEntry
	err = validateInput(first, view, flags, nil)
	if !errors.As(err, &rerr) || rerr.ErrorCode != ErrScriptValidation ||
		!strings.HasPrefix(rerr.Description, "failed to validate input ") {

		t.Fatalf("OP_FALSE output: got %v", err)
	}
	view.entries[op] = entry
}

// TestValidateTxInputs checks the per-transaction item builder and the
// sequential check against the goroutine validator: for every transaction
// of block 277647, txValidateItems gives one item per non-coinbase input in
// input order, and validateTxInputs and txValidator.Validate both accept;
// with one output script replaced by OP_FALSE, both return the same error.
func TestValidateTxInputs(t *testing.T) {
	testBlockNum := 277647
	blocks, err := loadBlocks(fmt.Sprintf("%d.dat.bz2", testBlockNum))
	if err != nil {
		t.Fatalf("Error loading file: %v", err)
	}
	view, err := loadUtxoView(fmt.Sprintf("%d.utxostore.bz2", testBlockNum))
	if err != nil {
		t.Fatalf("Error loading txstore: %v", err)
	}
	flags := txscript.ScriptBip16

	var spender *btcutil.Tx
	for _, tx := range blocks[0].Transactions() {
		items := txValidateItems(tx, nil)
		var want []int
		for i, txIn := range tx.MsgTx().TxIn {
			if txIn.PreviousOutPoint.Index != math.MaxUint32 {
				want = append(want, i)
			}
		}
		if len(items) != len(want) {
			t.Fatalf("tx %v: %d items, want %d", tx.Hash(),
				len(items), len(want))
		}
		for k, item := range items {
			if item.txInIndex != want[k] || item.tx != tx ||
				item.txIn != tx.MsgTx().TxIn[want[k]] ||
				item.sigHashes != nil {

				t.Fatalf("tx %v: item %d does not match input %d",
					tx.Hash(), k, want[k])
			}
		}
		if err := validateTxInputs(tx, nil, view, flags, nil); err != nil {
			t.Fatalf("tx %v: %v", tx.Hash(), err)
		}
		validator := newTxValidator(view, flags, nil, nil)
		if err := validator.Validate(items); err != nil {
			t.Fatalf("tx %v: %v", tx.Hash(), err)
		}
		if spender == nil && len(items) > 0 {
			spender = tx
		}
	}
	if spender == nil {
		t.Fatalf("the test block has no inputs to validate")
	}

	op := spender.MsgTx().TxIn[0].PreviousOutPoint
	entry := view.LookupEntry(op)
	falseEntry := entry.Clone()
	falseEntry.pkScript = []byte{txscript.OP_FALSE}
	view.entries[op] = falseEntry
	seqErr := validateTxInputs(spender, nil, view, flags, nil)
	validator := newTxValidator(view, flags, nil, nil)
	parErr := validator.Validate(txValidateItems(spender, nil))
	view.entries[op] = entry
	if seqErr == nil || parErr == nil || seqErr.Error() != parErr.Error() {
		t.Fatalf("OP_FALSE output: sequential %v, validator %v", seqErr,
			parErr)
	}
}
