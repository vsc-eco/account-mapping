package mapping

import (
	"strings"
	"testing"
)

// Once a complete proof finds the vault short ("si" set: the nodes stop the
// vault's keysigns), no proof lifts the halt, from an older block or a newer
// one. After the owner lifted it, the old short proof does not set it again.
func TestCUSTODYSTALE_NoProofLiftsTheHalt(t *testing.T) {
	w := newMigWorld(t) // gen 0 retiring, gen 1 active; booked custody 3.5 ETH
	prove := func(p0, p1 *AccountProof) (string, error) {
		t.Helper()
		if out, err := HandleProveCustody(&ProveCustodyParams{Gen: 1, Proof: p1}); err != nil || !strings.Contains(out, "1 of 2") {
			t.Fatalf("first generation: %q %v", out, err)
		}
		return HandleProveCustody(&ProveCustodyParams{Gen: 0, Proof: p0})
	}
	full0, full1 := w.twoAccounts(w.gen0, wei("1000000000000000000"), w.gen1, wei("2500000000000000000"))   // block A
	short0, short1 := w.twoAccounts(w.gen0, wei("1000000000000000000"), w.gen1, wei("2000000000000000000")) // block B > A: 0.5 ETH gone
	if full0.BlockHeight >= short0.BlockHeight {
		t.Fatalf("fixture: full proof block %d not before the short one %d", full0.BlockHeight, short0.BlockHeight)
	}
	if out, err := prove(short0, short1); err != nil || !SolvencyHalted() {
		t.Fatalf("0.5 ETH short at block %d: %q %v halted=%v", short0.BlockHeight, out, err, SolvencyHalted())
	}
	out, err := prove(full0, full1)
	if err == nil || !SolvencyHalted() {
		t.Fatalf("a full proof from block %d, before the shortfall at %d: %q %v halted=%v; want the halt kept",
			full0.BlockHeight, short0.BlockHeight, out, err, SolvencyHalted())
	}
	back0, back1 := w.twoAccounts(w.gen0, wei("1000000000000000000"), w.gen1, wei("2500000000000000000")) // block C > B
	if out, err := prove(back0, back1); err == nil || !SolvencyHalted() {
		t.Fatalf("custody back at block %d: %q %v halted=%v; want the halt kept", back0.BlockHeight, out, err, SolvencyHalted())
	}
	SetCustodyCheck(false)
	SetCustodyCheck(true)
	if _, err := HandleProveCustody(&ProveCustodyParams{Gen: 1, Proof: short1}); err == nil || SolvencyHalted() {
		t.Fatalf("the short proof the owner has cleared was taken again: %v halted=%v", err, SolvencyHalted())
	}
}
