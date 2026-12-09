package mapping

// EVM-THEFT-FEE-SUBSTITUTION-BLIND-1 (R3b row 4): confirmSpend compared only
// to/value/data, so a vault-signed copy of a withdrawal with a huge tip (or a
// type-4 authorization list) burned vault ETH as gas and was accepted with no
// halt. A mined tx at the nonce must now stay within the gas terms of the
// versions the bridge signed (SignedMaxGas / SignedMaxFeeCap). A mismatch sets the
// theft halt, so every legitimately signed version must pass: the traps below.

import (
	"encoding/hex"
	"math/big"
	"testing"

	"evm-mapping-contract/contract/constants"
	"evm-mapping-contract/contract/crypto"
	"evm-mapping-contract/sdk"
)

// tracked makes the world's pending spend one signed under this code (the
// queue calls noteSigned at the first signing).
func tracked(t *testing.T) *PendingSpend {
	t.Helper()
	ps := GetPendingSpend(0)
	noteSignedFee(ps, gsLimit, gsFeeCap, true) // the world's withdrawal, as the queue signs it
	StorePendingSpend(*ps)
	return ps
}

func feeSubTo(t *testing.T) [20]byte {
	to, _ := crypto.HexToAddress("0x00000000000000000000000000000000000000e2")
	return to
}

func TestFeeSubstitution_AHugeTipCopyHalts(t *testing.T) {
	defer sdk.ResetStubState()
	for _, c := range []struct {
		tip      uint64
		wantHalt bool
	}{{gsTip, false}, {1_000_000_000_000, true}, {100_000_000_000_000, true}} {
		w := newGasWorld(t, constants.NativeAsset)
		tracked(t)
		feeCap := c.tip + 1_000_000_000
		if c.tip == gsTip {
			feeCap = gsFeeCap
		}
		variant := BuildETHWithdrawalTxGas(1, 0, c.tip, feeCap, feeSubTo(t), big.NewInt(1e18), gsLimit)
		_ = HandleConfirmSpend(w.mine(150, hex.EncodeToString(variant), 1), 1)
		if TheftHalted() != c.wantHalt {
			t.Fatalf("tip %d gwei: theft halt %v, want %v", c.tip/1e9, TheftHalted(), c.wantHalt)
		}
	}
}

// Trap 1: a replacement re-prices at 3 x the CURRENT base fee, so after a
// base-fee drop it has a LOWER fee cap than the original, and the original can
// still mine: no halt.
func TestFeeSubstitution_OriginalMinesAfterACheaperReplacement(t *testing.T) {
	defer sdk.ResetStubState()
	w := newGasWorld(t, constants.NativeAsset)
	ps := tracked(t)
	original := ps.UnsignedTxHex
	cheaper := BuildETHWithdrawalTxGas(1, 0, 4_000_000_000, gsFeeCap/2, feeSubTo(t), big.NewInt(1e18), gsLimit)
	ps.UnsignedTxHex = hex.EncodeToString(cheaper)
	noteSignedFee(ps, gsLimit, gsFeeCap/2, false)
	StorePendingSpend(*ps)
	_ = HandleConfirmSpend(w.mine(150, original, 1), 1)
	if TheftHalted() {
		t.Fatal("the original, legitimately signed version mined and the bridge halted")
	}
}

// Trap 2: a dearer re-sign while the reserve could not prepay all of it leaves
// GasCost below what was signed; the dearer version mining is not a theft.
func TestFeeSubstitution_DearerVersionSignedWhileTheReserveWasShort(t *testing.T) {
	defer sdk.ResetStubState()
	w := newGasWorld(t, constants.NativeAsset)
	ps := tracked(t)
	dearer := BuildETHWithdrawalTxGas(1, 0, 4_000_000_000, gsFeeCap*3, feeSubTo(t), big.NewInt(1e18), gsLimit)
	ps.UnsignedTxHex = hex.EncodeToString(dearer)
	noteSignedFee(ps, gsLimit, gsFeeCap*3, false) // GasCost deliberately left as it was
	StorePendingSpend(*ps)
	_ = HandleConfirmSpend(w.mine(150, ps.UnsignedTxHex, 1), 1)
	if TheftHalted() {
		t.Fatal("the dearer signed version mined and the bridge halted")
	}
}

// Trap 3: a spend signed before the update has no record of its original; a
// later re-sign must not start one, or the original would read as a theft.
// Such a spend is checked on content only, as before.
func TestFeeSubstitution_PreUpdateSpendStaysUnchecked(t *testing.T) {
	defer sdk.ResetStubState()
	w := newGasWorld(t, constants.NativeAsset)
	ps := GetPendingSpend(0) // not tracked: signed before the update
	original := ps.UnsignedTxHex
	noteSignedFee(ps, 21_000, gsFeeCap/4, false)
	if ps.SignedMaxGas != 0 {
		t.Fatal("a re-sign started tracking a spend whose original version is unknown")
	}
	StorePendingSpend(*ps)
	_ = HandleConfirmSpend(w.mine(150, original, 1), 1)
	if TheftHalted() {
		t.Fatal("a pre-update spend's original mined and the bridge halted")
	}
}

func TestFeeSubstitution_ParserSeesTypeGasAndLists(t *testing.T) {
	unsigned := BuildETHWithdrawalTxGas(1, 0, gsTip, gsFeeCap, feeSubTo(t), big.NewInt(1e18), gsLimit)
	one := make([]byte, 32)
	one[31] = 1
	signedLike, err := AttachSignature(unsigned, 0, one, one) // the parser reads fields, not the signature
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseTransaction(signedLike)
	if err != nil || parsed.Type != 2 || parsed.Gas != gsLimit || parsed.GasFeeCap != gsFeeCap || parsed.ExtraLists {
		t.Fatalf("parsed %+v err %v", parsed, err)
	}
	ps := &PendingSpend{}
	noteSignedFee(ps, gsLimit, gsFeeCap, true)
	tx := &ParsedTx{Type: 2, Gas: gsLimit, GasFeeCap: gsFeeCap}
	if err := gasSubstitution(ps, tx); err != nil {
		t.Fatalf("the bridge's own version refused: %v", err)
	}
	for name, bad := range map[string]*ParsedTx{
		"legacy":        {Type: 0, Gas: gsLimit, GasFeeCap: gsFeeCap},
		"access list":   {Type: 2, Gas: gsLimit, GasFeeCap: gsFeeCap, ExtraLists: true},
		"more gas":      {Type: 2, Gas: gsLimit + 1, GasFeeCap: gsFeeCap},
		"dearer fee":    {Type: 2, Gas: gsLimit, GasFeeCap: gsFeeCap + 1},
		"type-4 (7702)": {Type: 4, Gas: gsLimit, GasFeeCap: gsFeeCap},
	} {
		if gasSubstitution(ps, bad) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The drop proof used to accept ANY vault-signed reverted tx at the nonce
// (R3b): a foreign tx closed the withdrawal through cancel / expire while
// confirmSpend on the same tx halts. It is now refused on the drop paths (the
// spend stays open, nothing refunded, the nonce does not move) and left to
// confirmSpend, which sets the theft halt.
func TestFeeSubstitution_DropPathsRefuseForeignContent(t *testing.T) {
	defer sdk.ResetStubState()
	for _, path := range []string{"confirmSpend", "cancelMyWithdrawal", "expireWithdrawal", "clearNonce"} {
		w := newGasWorld(t, constants.NativeAsset)
		foreign, _ := crypto.HexToAddress("0x000000000000000000000000000000000000bad2")
		variant := BuildETHWithdrawalTxGas(1, 0, gsTip, gsFeeCap, foreign, big.NewInt(0), gsLimit)
		req := w.mine(1400, hex.EncodeToString(variant), 0) // reverted
		before := GetBalance("hive:alice", "eth")
		var err error
		switch path {
		case "confirmSpend":
			err = HandleConfirmSpend(req, 1)
		case "cancelMyWithdrawal":
			w.caller("hive:alice")
			err = HandleCancelMyWithdrawal(0, dropProof(req, 0), 1)
		case "expireWithdrawal":
			w.caller("hive:mallory")
			err = HandleExpireWithdrawal(0, dropProof(req, 0), 1)
		case "clearNonce":
			err = HandleClearNonce(1, dropProof(req, 0))
		}
		if path == "confirmSpend" {
			if !TheftHalted() {
				t.Fatal("confirmSpend on a foreign vault tx at the nonce did not halt")
			}
			continue
		}
		if err == nil || GetConfirmedNonce() != 0 || GetBalance("hive:alice", "eth").Cmp(before) != 0 {
			t.Fatalf("%s accepted a foreign vault tx as the drop: err=%v nonce=%d alice %s -> %s", path, err, GetConfirmedNonce(), before, GetBalance("hive:alice", "eth"))
		}
	}
}

// The migration sweep: a mined tx matches a signed version only within that
// version's gas terms; a huge-tip copy of a version's to/value/data matches
// none, so HandleConfirmSweep sets the theft halt (its no-match branch). A
// record without the fields (0) is checked on content only. The A01 scenario
// (a01_migration_test.go) keeps confirming faithfully mined versions,
// re-driven ones included.
func TestFeeSubstitution_SweepGasWithinItsVersion(t *testing.T) {
	const gas, feeCap = 250_000, uint64(40_000_000_000)
	ok := &ParsedTx{Type: 2, Gas: gas, GasFeeCap: feeCap}
	if !sweepGasWithin(ok, gas, feeCap) {
		t.Fatal("the signed version itself did not match")
	}
	for name, bad := range map[string]*ParsedTx{
		"huge tip / fee cap": {Type: 2, Gas: gas, GasFeeCap: feeCap * 1000},
		"more gas":           {Type: 2, Gas: gas + 1, GasFeeCap: feeCap},
		"legacy":             {Type: 0, Gas: gas, GasFeeCap: feeCap},
		"type-4 (7702)":      {Type: 4, Gas: gas, GasFeeCap: feeCap},
		"access list":        {Type: 2, Gas: gas, GasFeeCap: feeCap, ExtraLists: true},
	} {
		if sweepGasWithin(bad, gas, feeCap) {
			t.Errorf("%s matched a signed sweep version", name)
		}
	}
	if !sweepGasWithin(&ParsedTx{Type: 2, Gas: 1 << 40, GasFeeCap: 1 << 50}, 0, 0) {
		t.Fatal("a record without gas fields must be checked on content only, as before")
	}
}
