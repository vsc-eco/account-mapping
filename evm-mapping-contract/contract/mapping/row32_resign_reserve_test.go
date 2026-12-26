package mapping

import (
	"math/big"
	"reflect"
	"strings"
	"testing"

	"evm-mapping-contract/contract/constants"
	"evm-mapping-contract/sdk"
)

// EVM-RESIGN-GASDEBT-DRIFT-1 (owner 12-08, option A): a re-signed version
// (replaceWithdrawal or rollWithdrawal) whose extra gas beyond what the
// withdrawal prepaid the gas reserve cannot cover in full is refused before
// anything is booked or signed; the withdrawal keeps its current version.

func setReserve(v string) {
	sdk.StateSetObject(constants.GasReserveKey, v)
	SetSupply("eth", Supply{Active: wei(v), User: new(big.Int), Fee: new(big.Int)})
}

func refusedForReserve(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "EVM-RESIGN-GASDEBT-DRIFT-1") {
		t.Fatalf("%s with a short reserve: err %v, want the reserve refusal", what, err)
	}
}

// unchanged: nothing booked or signed. The runtime also reverts every write
// of an aborted call (main.go aborts on the handler's error); the vault
// address cache ("vac-") a key lookup fills is derived data and is skipped.
func unchanged(t *testing.T, what string, before map[string]string, signs int) {
	t.Helper()
	after := sdk.TestStateCopy()
	for _, m := range []map[string]string{before, after} {
		for k := range m {
			if strings.HasPrefix(k, "vac-") {
				delete(m, k)
			}
		}
	}
	if !reflect.DeepEqual(before, after) {
		for k, v := range after {
			if before[k] != v {
				t.Errorf("%s: state key %q changed %q -> %q", what, k, before[k], v)
			}
		}
		for k := range before {
			if _, ok := after[k]; !ok {
				t.Errorf("%s: state key %q deleted", what, k)
			}
		}
		t.FailNow()
	}
	if got := len(sdk.TestSignRequests()); got != signs {
		t.Fatalf("%s: %d signature requests, want %d (nothing signed)", what, got, signs)
	}
	if strings.Contains(strings.Join(sdk.TestLogs(), "\n"), "gasdebt") {
		t.Fatalf("%s: a gasdebt line was logged", what)
	}
}

// replaceWithdrawal: 21,000 gas at 3 x 1 gwei + 4 gwei = 147e12 wei, prepaid
// 84e12, so the version needs 63e12 from the reserve. One wei short is
// refused with nothing changed; exactly enough is signed and empties it.
func TestRow32_ReplacementTheReserveCannotCoverIsRefused(t *testing.T) {
	defer sdk.ResetStubState()
	newRollWorld(t)
	ps := GetPendingSpend(0)
	ps.GasCost = big.NewInt(84_000_000_000_000)
	StorePendingSpend(*ps)
	setReserve("62999999999999")
	before, signs := sdk.TestStateCopy(), len(sdk.TestSignRequests())
	refusedForReserve(t, "replaceWithdrawal", HandleReplaceWithdrawal([20]byte{}, 1))
	unchanged(t, "refused replaceWithdrawal", before, signs)

	setReserve("63000000000000")
	if err := HandleReplaceWithdrawal([20]byte{}, 1); err != nil {
		t.Fatalf("replaceWithdrawal with the reserve covering it exactly: %v", err)
	}
	if getGasReserve().Sign() != 0 || GetPendingSpend(0).GasCost.Cmp(big.NewInt(147_000_000_000_000)) != 0 {
		t.Fatalf("reserve %s prepaid %s, want 0 and 147e12", getGasReserve(), GetPendingSpend(0).GasCost)
	}
	if len(sdk.TestSignRequests()) != signs+1 {
		t.Fatalf("sign requests %v, want one more", sdk.TestSignRequests())
	}
}

// rollWithdrawal: the 21,000-gas cancel at 7 gwei of a withdrawal that
// prepaid nothing needs 147e12 from the reserve. Short: refused, the
// withdrawal is not marked rolled and keeps its signed version, and the
// re-sign cooldown does not start. After a to_reserve top-up it rolls.
func TestRow32_RollTheReserveCannotCoverIsRefused(t *testing.T) {
	defer sdk.ResetStubState()
	w := newRollWorld(t)
	w.last = 100 + constants.WithdrawalRollWindow
	w.header(w.last, [32]byte{}, [32]byte{})
	setReserve("1000")
	before, signs := sdk.TestStateCopy(), len(sdk.TestSignRequests())
	refusedForReserve(t, "rollWithdrawal", w.roll())
	unchanged(t, "refused rollWithdrawal", before, signs)
	if GetPendingSpend(0).Rolled {
		t.Fatal("marked rolled after the refusal")
	}

	setReserve("147000000000000")
	if err := w.roll(); err != nil {
		t.Fatalf("roll after the top-up: %v", err)
	}
	if ps := GetPendingSpend(0); !ps.Rolled || getGasReserve().Sign() != 0 || len(sdk.TestSignRequests()) != signs+1 {
		t.Fatalf("rolled %v reserve %s sign requests %v", ps.Rolled, getGasReserve(), sdk.TestSignRequests())
	}
}

// A re-sign that needs no extra gas (the prepaid amount already covers the
// new version) goes through with an empty reserve.
func TestRow32_NoExtraNeedsNoReserve(t *testing.T) {
	defer sdk.ResetStubState()
	newRollWorld(t)
	ps := GetPendingSpend(0)
	ps.GasCost = big.NewInt(147_000_000_000_000)
	StorePendingSpend(*ps)
	setReserve("0")
	if err := HandleReplaceWithdrawal([20]byte{}, 1); err != nil {
		t.Fatalf("replaceWithdrawal fully prepaid with an empty reserve: %v", err)
	}
	if getGasReserve().Sign() != 0 || GetPendingSpend(0).GasCost.Cmp(big.NewInt(147_000_000_000_000)) != 0 {
		t.Fatalf("reserve %s prepaid %s", getGasReserve(), GetPendingSpend(0).GasCost)
	}
}

// R32-C1 (d2): a retiring generation's in-flight withdrawal whose re-sign is
// refused stays in flight, so the generation keeps its nonces, its sweep
// waits behind it and it does not retire, until gas falls or the reserve is
// topped up. Its books are not touched by the refusal.
func TestRow32_RetiringGenerationWaitsForTheReserve(t *testing.T) {
	defer sdk.ResetStubState()
	_, gen1 := rotatedWithInFlight(t)
	setVaultBook(0, "eth", wei("1000000000000000000"))
	sdk.StateSetObject(constants.GasReserveKey, "0")
	before, signs := sdk.TestStateCopy(), len(sdk.TestSignRequests())
	refusedForReserve(t, "replaceWithdrawal of generation 0", HandleReplaceWithdrawal(gen1, 1))
	unchanged(t, "refused replacement of generation 0", before, signs)
	if c, _ := WithdrawCeiling(0); c != 1 || SweepNonce(0) != 1 {
		t.Fatalf("ceiling %d sweep nonce %d, want the sweep still behind nonce 0", c, SweepNonce(0))
	}
	if out, _ := ReconcileRetiringVaults(11155111); out != "retire: no generation transitions" {
		t.Fatalf("generation 0 retired with its withdrawal still in flight: %q", out)
	}

	sdk.StateSetObject(constants.GasReserveKey, "1000000000000000000")
	if err := HandleReplaceWithdrawal(gen1, 1); err != nil {
		t.Fatalf("replacement after the top-up: %v", err)
	}
	if signRequestsFor("primary") != 2 {
		t.Fatalf("sign requests %v, want generation 0's key to sign the replacement", sdk.TestSignRequests())
	}
}
