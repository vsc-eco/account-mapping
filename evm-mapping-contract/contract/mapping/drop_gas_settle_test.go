package mapping

// EVM-DROP-GAS-UNSETTLED-1 (R3b): one reverted withdrawal with prepaid gas,
// closed by each path that accepts the same reverted receipt. confirmSpend
// settled the real gas (EVM-FEE-1); the drop-proof paths (cancelMyWithdrawal,
// expireWithdrawal, clearNonce) deleted the gas shares unsettled, so the
// withdrawer (ETH) or the reserve (USDC) was short the unused prepaid gas. Every
// path must now leave the same balances as confirmSpend.

import (
	"math/big"
	"testing"

	"evm-mapping-contract/contract/constants"
	"evm-mapping-contract/sdk"
)

func TestDropPathsSettleGasLikeConfirm(t *testing.T) {
	for _, asset := range []string{constants.NativeAsset, "usdc"} {
		dropGasSameAsConfirm(t, asset)
	}
}

func dropGasSameAsConfirm(t *testing.T, asset string) {
	defer sdk.ResetStubState()
	type out struct{ alice, reserve, active, user *big.Int }
	run := func(path string) out {
		w := newGasWorld(t, asset)
		req, _ := w.mineAt(1400, 0, 0, 0, 30_000)
		req.IntentAsset = asset // reverted, 30,000 gas used
		var err error
		switch path {
		case "confirmSpend":
			err = HandleConfirmSpend(req, 1)
		case "cancelMyWithdrawal":
			w.caller("hive:alice")
			err = HandleCancelMyWithdrawal(0, dropProof(req, 0), 1)
		case "expireWithdrawal":
			w.caller("hive:mallory") // a stranger, after the 1,200-block window
			err = HandleExpireWithdrawal(0, dropProof(req, 0), 1)
		case "clearNonce":
			err = HandleClearNonce(1, dropProof(req, 0))
		}
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		s := GetSupply("eth")
		o := out{GetBalance("hive:alice", asset), getGasReserve(), new(big.Int).Set(s.Active), new(big.Int).Set(s.User)}
		t.Logf("VERDICT "+asset+" %-18s alice=%s reserve=%s Active=%s User=%s nonce=%d", path, o.alice, o.reserve, o.active, o.user, GetConfirmedNonce())
		return o
	}
	ref := run("confirmSpend")
	unused := gsUnused(30_000)
	t.Logf("expected unused prepaid gas = %s wei", unused)
	for _, p := range []string{"cancelMyWithdrawal", "expireWithdrawal", "clearNonce"} {
		o := run(p)
		if o.alice.Cmp(ref.alice) != 0 || o.reserve.Cmp(ref.reserve) != 0 || o.active.Cmp(ref.active) != 0 {
			t.Errorf("DEVIATION "+asset+" %s: alice %s vs confirm %s (short %s wei), reserve %s vs %s, Active %s vs %s",
				p, o.alice, ref.alice, new(big.Int).Sub(ref.alice, o.alice), o.reserve, ref.reserve, o.active, ref.active)
		}
	}
}
