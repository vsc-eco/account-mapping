package mapping

// A swap paid from Ethereum carries the depositor's limit on what its payout
// pays for gas or miner fees (max_fee, short f). It reaches the router as is,
// and one that cannot be read leaves the swap unrun, so the deposit is owed
// home whole instead of swapped with no limit.

import (
	"math/big"
	"strings"
	"testing"

	"evm-mapping-contract/contract/constants"
	"evm-mapping-contract/contract/crypto"
)

func TestMaxFeeInstruction_ReachesTheRouter(t *testing.T) {
	const btc = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
	for _, instr := range []string{
		"s=" + btc + "&a=btc&m=1&c=BTC&f=12000",
		"swap_to=" + btc + "&asset_out=btc&min_amount_out=1&destination_chain=BTC&max_fee=12000",
	} {
		sent, err := affMap(t, DepositContractAddress(rp7Vault), instr)
		if err != nil {
			t.Fatalf("%q: map: %v", instr, err)
		}
		if len(*sent) != 1 || !strings.Contains((*sent)[0], `"max_fee":12000`) {
			t.Fatalf("%q: router payload %v", instr, *sent)
		}
	}
	sent, err := affMap(t, DepositContractAddress(rp7Vault), "s="+btc+"&a=btc&m=1&c=BTC")
	if err != nil || len(*sent) != 1 || strings.Contains((*sent)[0], "max_fee") {
		t.Fatalf("no limit asked: %v %v", *sent, err)
	}
}

func TestMaxFeeInstruction_AnUnreadableOneIsOwedHome(t *testing.T) {
	for _, bad := range []string{"&f=", "&f=0", "&f=-5", "&f=abc", "&f=1.5", "&max_fee=9223372036854775808", "&max_fee="} {
		sent, err := affMap(t, DepositContractAddress(rp7Vault), "s=hive:bob&a=hbd&m=1&c=MAGI"+bad)
		if err != nil {
			t.Fatalf("%q: map: %v", bad, err)
		}
		if len(*sent) != 0 {
			t.Errorf("%q: reached the router: %v", bad, *sent)
		}
		if got := GetBalance(constants.OwedHomeHoldAccount, "USDC"); got.Cmp(big.NewInt(3_000_000)) != 0 {
			t.Errorf("%q: owed-home holds %s USDC, want 3000000", bad, got)
		}
		if got := GetBalance(crypto.AddressToDID(rp7User), "USDC"); got.Sign() != 0 {
			t.Errorf("%q: the depositor was credited %s on Magi", bad, got)
		}
	}
}
