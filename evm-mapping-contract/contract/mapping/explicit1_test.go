package mapping

import (
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"evm-mapping-contract/contract/constants"
	"evm-mapping-contract/contract/crypto"
	"evm-mapping-contract/sdk"
)

// EXPLICIT-1 (owner 12-02, THORChain router model): a deposit from Ethereum is
// credited, swapped or owed home ONLY by the depositor's explicit, signed
// instructions. A swap runs inside the map (never deposit-then-swap), it must
// name a chain it may settle on from Ethereum (HIVE, ETH, BTC, or MAGI written
// out; BTC to a plain Bitcoin address, btc_payout_test.go), and it needs a
// positive min_amount_out. Everything else is owed
// home, never credited to the sender's own Magi account.

// x1Router records every router call and answers ok without pulling anything.
func x1Router(t *testing.T) *[]map[string]any {
	t.Helper()
	sdk.StateSetObject(constants.RouterContractIdKey, "vsc1router")
	calls := &[]map[string]any{}
	sdk.StubSetContractCallResponder(func(contractId, method, payload string) *string {
		var m map[string]any
		_ = json.Unmarshal([]byte(payload), &m)
		*calls = append(*calls, m)
		ok := `{"ok":true,"result":"{}"}`
		return &ok
	})
	return calls
}

func TestEXPLICIT1_ASwapNeedsAChainItMaySettleOn(t *testing.T) {
	base := []string{"swap_to=hive:bob", "asset_out=hbd", "min_amount_out=9"}
	cases := []struct {
		name  string
		chain string // "" = no destination_chain at all
		swaps bool
	}{
		{"none (would settle on Magi by default)", "", false},
		{"BTC to a Hive name (a Bitcoin payout needs a Bitcoin address)", "destination_chain=BTC", false},
		{"unknown chain", "destination_chain=SOL", false},
		{"empty value", "destination_chain=", false},
		{"MAGI written out", "destination_chain=MAGI", true},
		{"magi lower case (the router upper-cases)", "destination_chain=magi", true},
		{"HIVE", "destination_chain=HIVE", true},
		{"ETH", "destination_chain=ETH", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sdk.ResetStubState()
			sdk.ResetTestState()
			calls := x1Router(t)
			instr := append([]string{}, base...)
			if c.chain != "" {
				instr = append(instr, c.chain)
			}
			sender := shSender()
			did := crypto.AddressToDID(sender)
			dest, held := routeDeposit(sender, instr, "eth", big.NewInt(5_000), 1)
			if got := len(*calls) == 1; got != c.swaps {
				t.Fatalf("router called %d times, want swap=%v", len(*calls), c.swaps)
			}
			if !c.swaps {
				if dest != did || !held || getOwedHome(did, "eth").Cmp(big.NewInt(5_000)) != 0 {
					t.Fatalf("dest %q held=%v owed %s, want owed home in full to %s", dest, held, getOwedHome(did, "eth"), did)
				}
				if GetBalance(did, "eth").Sign() != 0 || GetBalance("hive:bob", "eth").Sign() != 0 {
					t.Fatal("a refused swap credited someone's Magi balance")
				}
			}
		})
	}
}

func TestEXPLICIT1_MinAmountOutMustBeAPositiveInteger(t *testing.T) {
	for _, m := range []string{"0", "000", "-1", "1e3", "1.5", "abc", " 5", ""} {
		t.Run("min="+m, func(t *testing.T) {
			sdk.ResetStubState()
			sdk.ResetTestState()
			calls := x1Router(t)
			_, held := routeDeposit(shSender(), []string{"swap_to=hive:bob", "asset_out=hbd", "min_amount_out=" + m, "destination_chain=MAGI"}, "eth", big.NewInt(5_000), 1)
			if len(*calls) != 0 || !held {
				t.Fatalf("min_amount_out=%q: router calls %d held=%v, want no swap and owed home", m, len(*calls), held)
			}
		})
	}
	sdk.ResetStubState()
	sdk.ResetTestState()
	calls := x1Router(t)
	routeDeposit(shSender(), []string{"swap_to=hive:bob", "asset_out=hbd", "min_amount_out=1", "destination_chain=MAGI"}, "eth", big.NewInt(5_000), 1)
	if len(*calls) != 1 {
		t.Fatalf("min_amount_out=1: router calls %d, want 1", len(*calls))
	}
}

func TestEXPLICIT1_ShortKeysMeanTheLongOnes(t *testing.T) {
	run := func(instr []string) map[string]any {
		sdk.ResetStubState()
		sdk.ResetTestState()
		calls := x1Router(t)
		routeDeposit(shSender(), instr, "eth", big.NewInt(5_000), 1)
		if len(*calls) != 1 {
			t.Fatalf("%v: router calls %d, want 1", instr, len(*calls))
		}
		return (*calls)[0]
	}
	long := run([]string{"swap_to=hive:bob", "asset_out=hbd", "min_amount_out=77", "destination_chain=HIVE"})
	short := run([]string{"s=hive:bob", "a=hbd", "m=77", "c=HIVE"})
	for _, k := range []string{"recipient", "asset_out", "min_amount_out", "destination_chain", "asset_in", "amount_in"} {
		if long[k] != short[k] {
			t.Fatalf("%s: long %v short %v", k, long[k], short[k])
		}
	}
	if short["recipient"] != "hive:bob" || short["min_amount_out"] != "77" || short["destination_chain"] != "HIVE" {
		t.Fatalf("short-key payload %v", short)
	}

	sdk.ResetStubState()
	sdk.ResetTestState()
	if dest, held := routeDeposit(shSender(), []string{"d=hive:alice"}, "eth", big.NewInt(5_000), 1); dest != "hive:alice" || held {
		t.Fatalf("d=hive:alice: %q held=%v, want an explicit credit to hive:alice", dest, held)
	}
	// A one-letter key the bridge does not know stays unknown (owed home).
	if _, held := routeDeposit(shSender(), []string{"x=hive:alice"}, "eth", big.NewInt(5_000), 1); !held {
		t.Fatal("an unknown short key was honoured")
	}
	if got := expandInstructionKey("swap_to=hive:bob"); got != "swap_to=hive:bob" {
		t.Fatalf("a long key was rewritten: %q", got)
	}
}

// A MagiDeposit whose recipient is instructions swaps in the map itself: the
// router is called once, nobody's balance is credited first, and a router that
// maps the same Deposit log again finds it processed (MAP-CEI-1).
func TestEXPLICIT1_MagiDepositETHSwapsInTheMap(t *testing.T) {
	w := newRP7World(t)
	dc := DepositContractAddress(rp7Vault)
	n, _, nodes := w.mine(1, depositLog(dc, rp7User, [20]byte{}, big.NewInt(1e18), "s=hive:bob&a=hbd&m=1&c=MAGI"))
	sdk.StateSetObject(constants.RouterContractIdKey, "vsc1router")
	var inner error
	var payload map[string]any
	calls := 0
	sdk.StubSetContractCallResponder(func(contractId, method, p string) *string {
		calls++
		if calls == 1 {
			_ = json.Unmarshal([]byte(p), &payload)
			inner = mapContract(n, nodes, 0)
		}
		ok := `{"ok":true,"result":"{}"}`
		return &ok
	})
	if err := mapContract(n, nodes, 0); err != nil {
		t.Fatalf("the deposit: %v", err)
	}
	if calls != 1 {
		t.Fatalf("router called %d times, want once", calls)
	}
	if inner == nil || !strings.Contains(inner.Error(), "already") {
		t.Fatalf("map re-entered from the router: %v, want refused as already processed", inner)
	}
	if payload["asset_in"] != "eth" || payload["recipient"] != "hive:bob" || payload["min_amount_out"] != "1" || payload["destination_chain"] != "MAGI" {
		t.Fatalf("router payload %v", payload)
	}
	did := crypto.AddressToDID(rp7User)
	if GetBalance(did, "eth").Sign() != 0 || GetBalance("hive:bob", "eth").Sign() != 0 {
		t.Fatalf("credited before the swap: sender %s bob %s, want nothing", GetBalance(did, "eth"), GetBalance("hive:bob", "eth"))
	}
	if self := GetBalance("contract:"+sdk.GetEnv().ContractId, "eth"); self.Sign() != 0 {
		t.Fatalf("the bridge keeps %s, want 0", self)
	}
	if s := GetSupply("eth"); s.User.Cmp(big.NewInt(1e18)) != 0 {
		t.Fatalf("user supply %s, want 1 ETH once", s.User)
	}
}

// The same for a token: one approve + depositToken swaps USDC straight from
// Ethereum (the owner's "no deposit then swap"), and its paying Transfer cannot
// be mapped again from the router's path.
func TestEXPLICIT1_MagiDepositTokenSwapsInTheMap(t *testing.T) {
	w := newRP7World(t)
	dc := DepositContractAddress(rp7Vault)
	n, receipt, nodes := w.mine(1,
		transferLog(rp7USDC, rp7User, rp7Vault, 3_000_000),
		depositLog(dc, rp7User, rp7USDC, big.NewInt(3_000_000), "s=hive:bob&a=hbd&m=1&c=HIVE"))
	sdk.StateSetObject(constants.RouterContractIdKey, "vsc1router")
	var innerTransfer, innerDeposit error
	var payload map[string]any
	calls := 0
	sdk.StubSetContractCallResponder(func(contractId, method, p string) *string {
		calls++
		if calls == 1 {
			_ = json.Unmarshal([]byte(p), &payload)
			innerTransfer = mapERC20(n, receipt, nodes, 0)
			innerDeposit = mapContract(n, nodes, 1)
		}
		ok := `{"ok":true,"result":"{}"}`
		return &ok
	})
	if err := mapContract(n, nodes, 1); err != nil {
		t.Fatalf("the deposit: %v", err)
	}
	if calls != 1 || innerTransfer == nil || innerDeposit == nil {
		t.Fatalf("calls %d, transfer re-map %v, deposit re-map %v: want one call and both refused", calls, innerTransfer, innerDeposit)
	}
	if !strings.EqualFold(payload["asset_in"].(string), "usdc") || payload["destination_chain"] != "HIVE" {
		t.Fatalf("router payload %v", payload)
	}
	did := crypto.AddressToDID(rp7User)
	if GetBalance(did, "USDC").Sign() != 0 || GetBalance("hive:bob", "USDC").Sign() != 0 {
		t.Fatal("credited before the swap")
	}
}

// A MagiDeposit recipient that is neither an account nor usable instructions
// is owed home and listed as a refund (r=instr), never credited.
func TestEXPLICIT1_MagiDepositUnusableInstructionsAreOwedHome(t *testing.T) {
	w := newRP7World(t)
	dc := DepositContractAddress(rp7Vault)
	mark := len(sdk.TestLogs())
	n, _, nodes := w.mine(1, depositLog(dc, rp7User, [20]byte{}, big.NewInt(1e18), "s=hive:bob&a=hbd"))
	if err := mapContract(n, nodes, 0); err != nil {
		t.Fatal(err)
	}
	did := crypto.AddressToDID(rp7User)
	if GetBalance(did, "eth").Sign() != 0 || getOwedHome(did, "eth").Cmp(big.NewInt(1e18)) != 0 {
		t.Fatalf("sender %s owed %s, want 0 and 1 ETH", GetBalance(did, "eth"), getOwedHome(did, "eth"))
	}
	wantRefundLogOnly(t, mark, "maprefund|t="+did+"|f="+crypto.AddressToHex(rp7User)+
		"|a=1000000000000000000|as=eth|bn="+u64(n)+"|ti=1|r=instr")
}

// A plain deposit at or below its own proving fee can never be sent home: it is
// fee (THORChain keeps a refund below its outbound fee). DEPOSIT-PROOFFEE-1:
// the deposit's own proving fee (capped at the deposit) now takes all of it,
// so nothing is held or owed and nothing reaches the gas reserve.
func TestEXPLICIT1_DustPlainDepositLeavesTheHold(t *testing.T) {
	w := newRP7World(t)
	SetProofFee("eth", big.NewInt(3e15))
	req := mineETHTransfer(t, w, big.NewInt(2e15), nil)
	if err := HandleMap(&MapParams{TxData: req}, rp7Vault, 11155111); err != nil {
		t.Fatal(err)
	}
	did := crypto.AddressToDID(mapceiSender(t))
	if getOwedHome(did, "eth").Sign() != 0 || GetBalance(constants.OwedHomeHoldAccount, "eth").Sign() != 0 {
		t.Fatalf("owed %s hold %s, want both 0 (dust is fee)", getOwedHome(did, "eth"), GetBalance(constants.OwedHomeHoldAccount, "eth"))
	}
	if feeBalance("eth").Cmp(big.NewInt(2e15)) != 0 || getGasReserve().Sign() != 0 {
		t.Fatalf("fee account %s, gas reserve %s; want the 2e15 dust as the deposit's fee and no reserve", feeBalance("eth"), getGasReserve())
	}
	ethInvariant(t, "after a dust plain deposit")
}

func u64(n uint64) string { return new(big.Int).SetUint64(n).String() }

// R2 (12-02 review; BTC MapSwap / SENDER-REFUND-1, THORChain refundTx): a
// deposit that asks for a swap is a swap even when it also names deposit_to.
// Whatever does not swap (refused by the bridge, refused by the router, or left
// by it) goes home to the sender on Ethereum, never onto the deposit_to account's
// Magi balance; and the router's return address is the sender, so a payout that
// comes back later is owed home too.
func TestEXPLICIT1_R2_ASwapWithDepositToNeverLandsOnMagi(t *testing.T) {
	full := []string{"deposit_to=hive:carol", "swap_to=hive:bob", "asset_out=hbd", "min_amount_out=9", "destination_chain=HIVE"}
	cases := []struct {
		name   string
		instr  []string
		router string // "": no router call expected; "revert"; "nothing pulled"
	}{
		{"no destination chain (the bridge refuses the swap)", full[:4], ""},
		{"swap_to is not a Magi identity", []string{"deposit_to=hive:carol", "swap_to=bob!", "asset_out=hbd", "min_amount_out=9", "destination_chain=HIVE"}, ""},
		{"no min_amount_out", []string{"deposit_to=hive:carol", "swap_to=hive:bob", "asset_out=hbd", "destination_chain=HIVE"}, ""},
		{"short keys, the router reverts", []string{"d=hive:carol", "s=hive:bob", "a=hbd", "m=9", "c=HIVE"}, "revert"},
		{"the router succeeds but pulls nothing", full, "nothing pulled"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sdk.ResetStubState()
			sdk.ResetTestState()
			sdk.StateSetObject(constants.RouterContractIdKey, "vsc1router")
			var payloads []map[string]any
			sdk.StubSetContractCallResponder(func(contractId, method, payload string) *string {
				var m map[string]any
				_ = json.Unmarshal([]byte(payload), &m)
				payloads = append(payloads, m)
				r := `{"ok":true,"result":"{}"}`
				if c.router == "revert" {
					r = `{"ok":false,"error":"reverted"}`
				}
				return &r
			})
			sender := shSender()
			did := crypto.AddressToDID(sender)
			routeDeposit(sender, c.instr, "eth", big.NewInt(5_000), 1)
			if (len(payloads) > 0) != (c.router != "") {
				t.Fatalf("router called %d times, want a call: %v", len(payloads), c.router != "")
			}
			for _, p := range payloads {
				ra, _ := p["return_address"].(map[string]any)
				if ra == nil || ra["address"] != did {
					t.Fatalf("router return_address %v, want the sender %s (never deposit_to)", p["return_address"], did)
				}
			}
			if got := GetBalance("hive:carol", "eth"); got.Sign() != 0 {
				t.Fatalf("the deposit_to account was credited %s from a swap that did not run", got)
			}
			if GetBalance(did, "eth").Sign() != 0 {
				t.Fatal("the sender's own Magi account was credited")
			}
			if got := getOwedHome(did, "eth"); got.Cmp(big.NewInt(5_000)) != 0 {
				t.Fatalf("owed home %s, want the whole 5000 back to the sender", got)
			}
		})
	}
}

// R2: deposit_to with no swap is still an explicit credit (unchanged).
func TestEXPLICIT1_R2_DepositToAloneIsStillCredited(t *testing.T) {
	sdk.ResetStubState()
	sdk.ResetTestState()
	sender := shSender()
	dest, held := routeDeposit(sender, []string{"deposit_to=hive:carol"}, "eth", big.NewInt(5_000), 1)
	if dest != "hive:carol" || held {
		t.Fatalf("dest %q held %v, want hive:carol credited", dest, held)
	}
	if getOwedHome(crypto.AddressToDID(sender), "eth").Sign() != 0 {
		t.Fatal("an explicit deposit_to was owed home")
	}
}
