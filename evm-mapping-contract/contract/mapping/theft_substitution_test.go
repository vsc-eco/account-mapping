package mapping

import (
	"encoding/hex"
	"math/big"
	"testing"

	"evm-mapping-contract/contract/crypto"
	"evm-mapping-contract/sdk"
)

// EVM-THEFT-NONCE-SUBSTITUTION-1 (row 54): a transaction signed by the vault at
// an AUTHORIZED nonce whose content the bridge never authorized sets the theft
// halt when its proof is submitted to the confirm path. The count-based
// reportUnauthorizedSpend cannot see it (the nonce count matches).

func TestTheftHaltOnSubstitutedWithdrawal(t *testing.T) {
	w := newRollWorld(t)
	defer sdk.ResetStubState()
	thief, _ := crypto.HexToAddress("0x00000000000000000000000000000000000000ee")
	sub := BuildETHWithdrawalTx(1, 0, 2_000_000_000, 40_000_000_000, thief, big.NewInt(1e18))
	if err := HandleConfirmSpend(w.mine(101, hex.EncodeToString(sub), 1), 1); err != nil {
		t.Fatalf("confirm of a proven substitute must succeed (to persist the halt): %v", err)
	}
	if !TheftHalted() {
		t.Fatal("a vault-signed substitute at the authorized nonce did not set the theft halt")
	}
	if GetPendingSpend(0) == nil || GetConfirmedNonce() != 0 {
		t.Fatal("the substituted withdrawal must stay open (nothing settled, nothing refunded)")
	}
	if GetBalance("hive:alice", "eth").Sign() != 0 {
		t.Fatalf("alice was refunded %s on a theft report", GetBalance("hive:alice", "eth"))
	}
}

func TestNoTheftHaltOnTheAuthorizedWithdrawal(t *testing.T) {
	w := newRollWorld(t)
	defer sdk.ResetStubState()
	if err := HandleConfirmSpend(w.mine(101, GetPendingSpend(0).UnsignedTxHex, 1), 1); err != nil {
		t.Fatalf("the authorized withdrawal: %v", err)
	}
	if TheftHalted() {
		t.Fatal("the authorized withdrawal set the theft halt")
	}
	if GetConfirmedNonce() != 1 {
		t.Fatalf("the authorized withdrawal did not settle (confirmed nonce %d)", GetConfirmedNonce())
	}
}

func TestTheftHaltOnSubstitutedSweep(t *testing.T) {
	w := newMigWorld(t)
	defer sdk.ResetStubState()
	gen0Bal := new(big.Int).Set(VaultBook(0, "eth"))
	if _, err := HandleMigrateVault(1, w.accountProof(w.gen0, 0, gen0Bal)); err != nil {
		t.Fatalf("migrateVault: %v", err)
	}
	eth := GetSweep(0, 0)
	if eth == nil || eth.Kind != "eth" {
		t.Fatal("expected an ETH sweep at gen-0 nonce 0")
	}
	ver := eth.Versions[0]
	val, _ := new(big.Int).SetString(ver.Value, 10)
	sub := hex.EncodeToString(BuildETHWithdrawalTxGas(1, 0, ver.TipCap, ver.FeeCap, [20]byte{0xee}, val, eth.Gas))
	if err := HandleConfirmSweep(w.mine(0, 0, w.sign(sub, 1), 1), 1); err != nil {
		t.Fatalf("confirm of a proven substitute sweep must succeed (to persist the halt): %v", err)
	}
	if !TheftHalted() {
		t.Fatal("a gen-0-signed substitute of the authorized sweep did not set the theft halt")
	}
	if GetSweep(0, 0) == nil {
		t.Fatal("the substituted sweep must stay open")
	}
}

func TestNoTheftHaltOnTheAuthorizedSweep(t *testing.T) {
	w := newMigWorld(t)
	defer sdk.ResetStubState()
	gen0Bal := new(big.Int).Set(VaultBook(0, "eth"))
	if _, err := HandleMigrateVault(1, w.accountProof(w.gen0, 0, gen0Bal)); err != nil {
		t.Fatalf("migrateVault: %v", err)
	}
	eth := GetSweep(0, 0)
	if err := HandleConfirmSweep(w.mine(0, 0, w.sign(eth.Versions[0].Unsigned, 1), 1), 1); err != nil {
		t.Fatalf("the authorized sweep: %v", err)
	}
	if TheftHalted() {
		t.Fatal("the authorized sweep set the theft halt")
	}
}
