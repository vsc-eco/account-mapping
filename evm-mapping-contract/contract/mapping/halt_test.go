package mapping

import (
	"strings"
	"testing"

	"evm-mapping-contract/contract/constants"
	"evm-mapping-contract/sdk"
)

// While a halt is set no node signs a withdrawal. It is refused at the one
// place every withdrawal passes, and the queue issues nothing.
func TestHALT_NoWithdrawalIsTaken(t *testing.T) {
	for _, key := range []string{constants.TheftHaltKey, constants.SolvencyHaltKey} {
		w := newMigWorld(t)
		sdk.StateSetObject(key, "1")
		n, q := GetPendingNonce(), QueueLen()
		_, err := submitWithdrawal(QueuedWithdrawal{From: "hive:alice", Asset: "eth", Amount: wei("1000000000000000000")}, w.gen1, 1)
		if err == nil || !strings.Contains(err.Error(), "Nothing was taken") {
			t.Fatalf("%s set, a withdrawal: %v", key, err)
		}
		if GetPendingNonce() != n || QueueLen() != q {
			t.Fatalf("%s set: a refused withdrawal got a number or a place in the queue", key)
		}
		if issuableNow(w.gen1) != nil {
			t.Fatalf("%s set: the queue would issue", key)
		}
	}
}
