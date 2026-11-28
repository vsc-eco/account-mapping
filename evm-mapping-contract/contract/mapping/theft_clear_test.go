package mapping

import (
	"math/big"
	"testing"
)

// THEFT-CLEAR-REARM-1 (THE NOTES 18al, devnet FS14 case B 11-11 and 11-28):
// after a real theft the stolen nonces stay on L1 for good, so with the flag as
// the only state the owner's clearTheftHalt was undone by the next round's
// report of the SAME theft and the bridge could never resume. From this fix a
// clear acknowledges the evidence proven so far: a report at or below the
// acknowledged nonce is refused, a further theft (a higher nonce) still halts.
func TestTheftClear_SameEvidenceDoesNotReArm(t *testing.T) {
	w := newMigWorld(t) // gen 0 retiring, gen 1 active
	report := func(gen uint32, addr [20]byte, nonce uint64) error {
		_, err := HandleReportUnauthorizedSpend(&ReportUnauthorizedSpendParams{Gen: gen, Proof: w.accountProof(addr, nonce, big.NewInt(1))})
		return err
	}
	setSweepNonce(0, 2) // gen 0 authorized 2 transactions
	if err := report(0, w.gen0, 5); err != nil || !TheftHalted() {
		t.Fatalf("theft (nonce 5 > authorized 2): err %v halted %v; want the halt", err, TheftHalted())
	}
	ClearTheftHalt()
	if TheftHalted() {
		t.Fatal("clear left the flag")
	}
	// The same theft, proven again at a newer header: must not re-arm.
	if err := report(0, w.gen0, 5); err == nil || TheftHalted() {
		t.Fatalf("the acknowledged theft re-armed the halt after the owner cleared it: err %v halted %v", err, TheftHalted())
	}
	// An older header (lower nonce, still above authorized): refused too.
	if err := report(0, w.gen0, 4); err == nil || TheftHalted() {
		t.Fatalf("an older proof of the acknowledged theft re-armed the halt: err %v halted %v", err, TheftHalted())
	}
	// A further theft from the same key (nonce above the acknowledged level) halts.
	if err := report(0, w.gen0, 6); err != nil || !TheftHalted() {
		t.Fatalf("a NEW theft after the clear did not halt: err %v halted %v", err, TheftHalted())
	}
	ClearTheftHalt()
	if err := report(0, w.gen0, 6); err == nil || TheftHalted() {
		t.Fatalf("the second acknowledged theft re-armed: err %v halted %v", err, TheftHalted())
	}
	// Another generation is not covered by gen 0's acknowledgement.
	SetPendingNonce(1)
	if err := report(1, w.gen1, 2); err != nil || !TheftHalted() {
		t.Fatalf("gen 1's own theft after gen 0's clear: err %v halted %v; want the halt", err, TheftHalted())
	}
}

// Several reports before the owner acts: the clear acknowledges the highest
// proven nonce, not the first one.
func TestTheftClear_AcknowledgesTheHighestEvidence(t *testing.T) {
	w := newMigWorld(t)
	setSweepNonce(0, 2)
	for _, n := range []uint64{3, 7} {
		HandleReportUnauthorizedSpend(&ReportUnauthorizedSpendParams{Gen: 0, Proof: w.accountProof(w.gen0, n, big.NewInt(1))})
	}
	ClearTheftHalt()
	if _, err := HandleReportUnauthorizedSpend(&ReportUnauthorizedSpendParams{Gen: 0, Proof: w.accountProof(w.gen0, 7, big.NewInt(1))}); err == nil || TheftHalted() {
		t.Fatalf("nonce 7 was proven before the clear; re-reporting it re-armed: err %v", err)
	}
	if _, err := HandleReportUnauthorizedSpend(&ReportUnauthorizedSpendParams{Gen: 0, Proof: w.accountProof(w.gen0, 8, big.NewInt(1))}); err != nil || !TheftHalted() {
		t.Fatalf("nonce 8 is new: err %v halted %v; want the halt", err, TheftHalted())
	}
}

// The same-nonce substitution halt (row 54) has the same shape: a proof of one
// substituted transaction stays valid forever. Acknowledged on clear; a
// different substitution still halts.
func TestTheftClear_SubstitutionAcknowledged(t *testing.T) {
	newMigWorld(t)
	var addr [20]byte
	addr[19] = 7
	haltForSubstitutedSpend("sweep", 1, addr, 100, "test")
	if !TheftHalted() {
		t.Fatal("substitution did not halt")
	}
	ClearTheftHalt()
	haltForSubstitutedSpend("sweep", 1, addr, 140, "test")
	if TheftHalted() {
		t.Fatal("the acknowledged substitution re-armed the halt")
	}
	haltForSubstitutedSpend("sweep", 2, addr, 150, "test")
	if !TheftHalted() {
		t.Fatal("a different substitution after the clear did not halt")
	}
}
