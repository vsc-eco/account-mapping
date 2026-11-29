package mapping

import (
	"math/big"
	"testing"

	"evm-mapping-contract/contract/constants"
	"evm-mapping-contract/sdk"
)

// EVM-ROLL-GAS-UNSETTLED-1 (row 72): a mined roll settles its real gas. R3 seed
// 102: 84e12 prepaid by the withdrawer (21,000 at 4 gwei), the roll priced at
// 3x the 1 gwei base fee + 4 gwei = 7 gwei draws 63e12 more from the reserve
// (147e12 prepaid); the roll burns 21,000 x min(7, 1+4) gwei = 105e12, so
// 42e12 the vault never spent goes back to the reserve that fronted it. Before:
// refunded to no one.
func TestRollMinedSettlesItsGas(t *testing.T) {
	w := newRollWorld(t)
	defer sdk.ResetStubState()
	sdk.StateSetObject(constants.GasReserveKey, "1000000000000000")
	SetSupply("eth", Supply{Active: wei("1000000000000000"), User: new(big.Int), Fee: new(big.Int)})
	ps := GetPendingSpend(0)
	ps.GasCost = big.NewInt(84_000_000_000_000)
	StorePendingSpend(*ps)
	w.last = 100 + constants.WithdrawalRollWindow
	w.header(w.last, [32]byte{}, [32]byte{})
	if err := w.roll(); err != nil {
		t.Fatal(err)
	}
	if got := getGasReserve(); got.Cmp(wei("937000000000000")) != 0 {
		t.Fatalf("reserve %s after the roll, want 937e12", got)
	}
	if err := HandleConfirmSpend(w.mine(w.last+1, GetPendingSpend(0).UnsignedTxHex, 1), 1); err != nil {
		t.Fatalf("confirm of the mined roll: %v", err)
	}
	if got := getGasReserve(); got.Cmp(wei("979000000000000")) != 0 {
		t.Fatalf("reserve %s after the mined roll, want 937e12 + the 42e12 the roll did not burn", got)
	}
	if got := GetBalance("hive:alice", "eth"); got.Cmp(big.NewInt(1e18)) != 0 {
		t.Fatalf("withdrawer %s, want the 1 ETH value back (her 84e12 prepaid all paid the roll)", got)
	}
}
