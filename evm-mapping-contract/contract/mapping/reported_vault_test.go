package mapping

import (
	"math/big"
	"testing"
	"time"

	"evm-mapping-contract/sdk"
)

// A reported vault takes no deposit mined after it was replaced, and once it is empty its
// old key can not set the halt again. A replaced vault without a report goes on as before.
func TestReportedVault_TakesNoDepositsOnceReplaced(t *testing.T) {
	w := newMigWorld(t) // gen 0 replaced at block 1000, gen 1 in use
	from := [20]byte{1}
	at := func(vault [20]byte, block uint64) error {
		d := newDepositTargets(vault)
		d.matched, d.l1 = vault, block
		return d.refuse(from)
	}
	if err := at(w.gen0, 1001); err != nil {
		t.Fatalf("late deposit at a healthy old vault: %v", err)
	}
	report := func(nonce uint64) error {
		_, err := HandleReportUnauthorizedSpend(&ReportUnauthorizedSpendParams{Gen: 0, Proof: w.accountProof(w.gen0, nonce, big.NewInt(1))})
		return err
	}
	if err := report(5); err != nil {
		t.Fatal(err)
	}
	for _, cleared := range []bool{false, true} {
		if cleared {
			ClearTheftHalt()
		}
		if err := at(w.gen0, 1001); err != errReportedVault {
			t.Errorf("cleared %v: a deposit after the replacement: %v", cleared, err)
		}
		if err := at(w.gen0, 1000); err != nil {
			t.Errorf("cleared %v: a deposit from before the replacement: %v", cleared, err)
		}
		if err := at(w.gen1, 1001); err != nil {
			t.Errorf("cleared %v: a deposit at the vault in use: %v", cleared, err)
		}
	}
	for _, a := range vaultAssets() { // swept, or written off by the owner
		setVaultBook(0, a, new(big.Int))
	}
	if err := report(9); err == nil || TheftHalted() {
		t.Errorf("an empty, replaced vault set the halt again: %v", err)
	}
}

// The newest stored block can be hours old at a key change. A deposit mined in those hours
// went to the vault in use, so the vault counts as replaced only from the clock's block on.
func TestReportedVault_ReplacedAtTheClocksBlock(t *testing.T) {
	w := newMigWorld(t)
	sdk.StubSetEnvJSON(`{"contract.id":"contract:test","msg.caller":"hive:op","msg.sender":"hive:op","msg.required_auths":["hive:op"],"block.timestamp":"` +
		w.now.Add(time.Hour).Format("2006-01-02T15:04:05") + `"}`)
	for g := uint32(0); g < 2; g++ {
		for _, a := range vaultAssets() {
			setVaultBook(g, a, new(big.Int))
		}
	}
	MintNextGeneration(uint32(w.n))
	sdk.StubSetTssKeyFor("primaryv2", "active,"+testPub3+",ecdsa,1,1")
	if _, _, _, err := ActivatePendingGeneration(uint32(w.n)); err != nil {
		t.Fatal(err)
	}
	vaults, _, _, err := LoadVaultState()
	if err != nil {
		t.Fatal(err)
	}
	if v := vaults[1]; v.Status != VaultStatusRetiring || v.RetiredHeight != 1300 {
		t.Errorf("status %d, replaced at %d, want 1300: the stored block 1000 and one hour", v.Status, v.RetiredHeight)
	}
}
