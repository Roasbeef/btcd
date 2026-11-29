// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package txscript

import (
	"bytes"
	"testing"

	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btclog"
)

// TestEngineDoesNotLog installs a trace-level logger and runs scripts through
// NewEngine/Execute that succeed, fail with a false stack (the case that used
// to dump a disassembly at trace level) and fail with an error.  The engine
// must not write anything to the package logger.
func TestEngineDoesNotLog(t *testing.T) {
	var buf bytes.Buffer
	logger := btclog.NewBackend(&buf).Logger("TXSC")
	logger.SetLevel(btclog.LevelTrace)
	UseLogger(logger)
	defer DisableLog()

	scripts := []struct {
		name     string
		sigPush  []byte
		pkScript []byte
		wantErr  bool
	}{
		{"true", nil, []byte{OP_1}, false},
		{"false", nil, []byte{OP_0}, true},
		{"dup-equal", []byte{OP_2}, []byte{OP_DUP, OP_EQUAL}, false},
		{"empty-stack", nil, []byte{OP_1, OP_DROP}, true},
		{"altstack", nil, []byte{OP_1, OP_TOALTSTACK, OP_1}, false},
		{"bad-op", nil, []byte{OP_VERIF}, true},
	}
	for _, test := range scripts {
		tx := wire.NewMsgTx(1)
		tx.AddTxIn(&wire.TxIn{SignatureScript: test.sigPush})
		tx.AddTxOut(&wire.TxOut{})
		vm, err := NewEngine(test.pkScript, tx, 0, StandardVerifyFlags,
			nil, nil, 0, nil)
		if err != nil {
			t.Fatalf("%s: NewEngine: %v", test.name, err)
		}
		err = vm.Execute()
		if (err != nil) != test.wantErr {
			t.Fatalf("%s: Execute err = %v, wantErr %v", test.name,
				err, test.wantErr)
		}
	}

	if buf.Len() != 0 {
		t.Fatalf("engine wrote to the package logger:\n%s", buf.String())
	}
}
