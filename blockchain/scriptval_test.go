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
