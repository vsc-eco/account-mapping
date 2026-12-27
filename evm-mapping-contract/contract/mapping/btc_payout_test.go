package mapping

import (
	"encoding/json"
	"math/big"
	"testing"

	"evm-mapping-contract/contract/constants"
	"evm-mapping-contract/contract/crypto"
	"evm-mapping-contract/sdk"
)

// Owner 12-17: ETH or USDC paid on Ethereum swaps to BTC paid out on Bitcoin
// (mainnet to mainnet), and a swap that does not complete never lands on a
// Magi account: it is owed home to the sender on Ethereum.

const (
	btcP2WPKH   = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"
	btcP2TR     = "bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297"
	btcP2PKH    = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"
	btcP2SH     = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"
	tbtcP2WPKH  = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
	sepoliaID   = uint64(11155111)
	ethMainnet  = uint64(1)
	btcDIDPrefx = "did:pkh:bip122:000000000019d6689c085ae165831e93:"
)

// btcRouter records every router call and answers with result.
func btcRouter(t *testing.T, result string) *[]map[string]any {
	t.Helper()
	sdk.ResetStubState()
	sdk.ResetTestState()
	sdk.StateSetObject(constants.RouterContractIdKey, "vsc1router")
	calls := &[]map[string]any{}
	sdk.StubSetContractCallResponder(func(_, _, payload string) *string {
		var m map[string]any
		_ = json.Unmarshal([]byte(payload), &m)
		*calls = append(*calls, m)
		r := result
		return &r
	})
	return calls
}

const routerOK = `{"ok":true,"result":"{}"}`

// noMagiCredit fails if the deposit reached any Magi balance it could be
// spent from: the sender's own account or the named recipient.
func noMagiCredit(t *testing.T, did, recipient, asset string) {
	t.Helper()
	if GetBalance(did, asset).Sign() != 0 || GetBalance(recipient, asset).Sign() != 0 {
		t.Fatalf("a Magi balance was credited: sender %s, %s %s", GetBalance(did, asset), recipient, GetBalance(recipient, asset))
	}
	if getRefundable(did, asset).Sign() != 0 {
		t.Fatalf("left refundable on the sender's Magi account: %s", getRefundable(did, asset))
	}
}

func TestBTCPayout_SwapsToAPlainBitcoinAddress(t *testing.T) {
	for _, asset := range []string{"eth", "usdc"} {
		for _, addr := range []string{btcP2WPKH, btcP2TR, btcP2PKH, btcP2SH, "BC1QAR0SRRR7XFKVY5L643LYDNW9RE59GTZZWF5MDQ"} {
			t.Run(asset+" to "+addr, func(t *testing.T) {
				calls := btcRouter(t, routerOK)
				sender := shSender()
				did := crypto.AddressToDID(sender)
				instr := []string{"swap_to=" + addr, "asset_out=btc", "min_amount_out=9", "destination_chain=BTC"}
				dest, held := routeDeposit(sender, instr, asset, big.NewInt(5_000), ethMainnet)
				if len(*calls) != 1 || held || dest != "" {
					t.Fatalf("router calls %d, dest %q held=%v: want one swap", len(*calls), dest, held)
				}
				p := (*calls)[0]
				if p["recipient"] != addr || p["destination_chain"] != "BTC" || p["asset_out"] != "btc" || p["asset_in"] != asset || p["min_amount_out"] != "9" {
					t.Fatalf("router payload %v", p)
				}
				// A payout that comes back after the swap is the sender's, not
				// the recipient's (only an EVM payout can come back; BTC cannot).
				ra, _ := p["return_address"].(map[string]any)
				if ra["chain"] != "MAGI" || ra["address"] != did {
					t.Fatalf("return_address %v, want the sender %s", p["return_address"], did)
				}
				noMagiCredit(t, did, addr, asset)
			})
		}
	}
}

// Altera's USDC deposit carries its instruction in a 128-byte recipient, so it
// uses the short keys.
func TestBTCPayout_ShortKeys(t *testing.T) {
	calls := btcRouter(t, routerOK)
	routeDeposit(shSender(), []string{"s=" + btcP2TR, "a=btc", "m=9", "c=BTC"}, "usdc", big.NewInt(5_000), ethMainnet)
	if len(*calls) != 1 || (*calls)[0]["recipient"] != btcP2TR || (*calls)[0]["destination_chain"] != "BTC" {
		t.Fatalf("short keys: %v", *calls)
	}
}

// Anything but a plain address on the paired Bitcoin network leaves the swap
// unrun: owed home in full, never on a Magi balance.
func TestBTCPayout_ANonBitcoinRecipientIsOwedHome(t *testing.T) {
	cases := []struct{ name, to string }{
		{"a Hive account", "hive:bob"},
		{"a bare Hive name", "bob"},
		{"an Ethereum address", "0xF434fb109Fb6467e4FC37345c48A8b23F11d329B"},
		{"a Bitcoin DID (the BTC contract decodes a plain address only)", btcDIDPrefx + btcP2WPKH},
		{"a testnet3 address on mainnet", tbtcP2WPKH},
		{"mixed-case bech32", "bc1qAR0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"},
		{"a character outside bech32", "bc1qbr0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"},
		{"too short", "bc1qar0s"},
		{"base58 with a zero", "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN0"},
		{"a testnet base58 prefix", "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn"},
		{"empty", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			calls := btcRouter(t, routerOK)
			sender := shSender()
			did := crypto.AddressToDID(sender)
			instr := []string{"swap_to=" + c.to, "asset_out=btc", "min_amount_out=9", "destination_chain=BTC"}
			dest, held := routeDeposit(sender, instr, "eth", big.NewInt(5_000), ethMainnet)
			if len(*calls) != 0 {
				t.Fatalf("router called with %v", *calls)
			}
			if dest != did || !held || getOwedHome(did, "eth").Cmp(big.NewInt(5_000)) != 0 {
				t.Fatalf("dest %q held=%v owed %s, want owed home in full", dest, held, getOwedHome(did, "eth"))
			}
			noMagiCredit(t, did, c.to, "eth")
		})
	}
}

// Sepolia pairs with Bitcoin testnet3, so a testnet bridge pays testnet
// addresses only.
func TestBTCPayout_TestnetPairsWithTestnet3(t *testing.T) {
	calls := btcRouter(t, routerOK)
	routeDeposit(shSender(), []string{"swap_to=" + tbtcP2WPKH, "asset_out=btc", "min_amount_out=9", "destination_chain=BTC"}, "eth", big.NewInt(5_000), sepoliaID)
	if len(*calls) != 1 || (*calls)[0]["recipient"] != tbtcP2WPKH {
		t.Fatalf("testnet3 address on Sepolia: %v", *calls)
	}
	calls = btcRouter(t, routerOK)
	if _, held := routeDeposit(shSender(), []string{"swap_to=" + btcP2WPKH, "asset_out=btc", "min_amount_out=9", "destination_chain=BTC"}, "eth", big.NewInt(5_000), sepoliaID); len(*calls) != 0 || !held {
		t.Fatalf("mainnet address on Sepolia: calls %d held=%v, want owed home", len(*calls), held)
	}
}

// The BTC mapping refuses the payout (wrong network, under its minimum, vault
// busy) or the swap misses min_amount_out: the router call reverts and the whole
// deposit is owed home to the sender on Ethereum. Nothing stays on Magi.
func TestBTCPayout_ARefusedPayoutIsOwedHomeNeverOnMagi(t *testing.T) {
	for _, reason := range []string{
		`destination btc address [` + btcP2WPKH + `] is not a mainnet address`,
		`amount below dust threshold`,
		`min_amount_out not met`,
	} {
		t.Run(reason, func(t *testing.T) {
			calls := btcRouter(t, `{"ok":false,"error":"`+reason+`"}`)
			sender := shSender()
			did := crypto.AddressToDID(sender)
			amt := big.NewInt(7_000)
			dest, held := routeDeposit(sender, []string{"s=" + btcP2WPKH, "a=btc", "m=9", "c=BTC"}, "usdc", amt, ethMainnet)
			if len(*calls) != 1 {
				t.Fatalf("router calls %d, want the swap tried once", len(*calls))
			}
			if dest != did || !held || getOwedHome(did, "usdc").Cmp(amt) != 0 {
				t.Fatalf("dest %q held=%v owed %s, want %s owed home", dest, held, getOwedHome(did, "usdc"), amt)
			}
			noMagiCredit(t, did, btcP2WPKH, "usdc")
		})
	}
}

// A Bitcoin address is a payout address for BTC only: naming one for a Hive or
// Magi settlement is not a Magi identity, so that swap stays unrun (as before).
func TestBTCPayout_ABitcoinAddressForAnotherChainIsOwedHome(t *testing.T) {
	for _, chain := range []string{"HIVE", "MAGI", "ETH"} {
		calls := btcRouter(t, routerOK)
		if _, held := routeDeposit(shSender(), []string{"swap_to=" + btcP2WPKH, "asset_out=hbd", "min_amount_out=9", "destination_chain=" + chain}, "eth", big.NewInt(5_000), ethMainnet); len(*calls) != 0 || !held {
			t.Fatalf("%s: calls %d held=%v, want owed home", chain, len(*calls), held)
		}
	}
}
