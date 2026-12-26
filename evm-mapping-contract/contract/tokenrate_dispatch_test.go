package main

import (
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"evm-mapping-contract/contract/admin"
	"evm-mapping-contract/contract/blocklist"
	"evm-mapping-contract/contract/constants"
	"evm-mapping-contract/contract/mapping"
	"evm-mapping-contract/sdk"
)

// TOKEN-RATE-1 through the owner's actions: naming the pool, and no second,
// hand-set price beside a proven one until the feed is removed.
func TestTokenRateFeed_OwnerActions(t *testing.T) {
	sdk.ResetTestStateStore()
	sdk.StateSetObject(constants.ChainIdKey, "1")
	dispatch := func(action, payload string) (abort interface{}) {
		defer func() { abort = recover() }()
		dispatchAdmin(action, []byte(payload))
		return nil
	}
	ok := func(action, payload string) {
		t.Helper()
		if a := dispatch(action, payload); a != nil {
			t.Fatalf("%s %s: %v", action, payload, a)
		}
	}
	refused := func(action, payload, want string) {
		t.Helper()
		if a := dispatch(action, payload); a == nil || !strings.Contains(fmt.Sprint(a), want) {
			t.Fatalf("%s %s: %v, want %q", action, payload, a, want)
		}
	}
	const feed = `{"symbol":"usdc","pool":"0x88e6A0c2dDD26FEEb64F039a2c41296FcB3f5640","slot":0,"eth_is_token0":false}`
	refused("setTokenRateFeed", feed, "not a registered token")
	ok("registerToken", `{"address":"0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48","symbol":"usdc","decimals":6,"min_withdrawal":3000000,"gas_limit":100000}`)
	refused("setTokenRateFeed", feed, "no rate to start from")
	refused("setTokenRateFeed", `nope`, "payload {symbol")
	ok("setTokenGasRate", `{"symbol":"usdc","rate":"1800000000"}`)
	ok("setProofFee", `{"asset":"usdc","amount":"150000"}`)
	ok("setTokenRateFeed", feed)
	refused("setTokenGasRate", `{"symbol":"usdc","rate":"1500000000"}`, "remove the feed")
	refused("setTokenGasRate", `{"symbol":"usdc","rate":"0"}`, "remove the feed")
	refused("setProofFee", `{"asset":"usdc","amount":"0"}`, "remove the feed")
	ok("setProofFee", `{"asset":"eth","amount":"60000000000000"}`)
	if mapping.TokenGasRate("usdc").Int64() != 1_800_000_000 || mapping.ProofFee("usdc").Int64() != 150_000 {
		t.Fatal("naming the feed changed a price before any proof")
	}
	ok("setTokenRateFeed", `{"symbol":"usdc","pool":""}`)
	refused("setTokenGasRate", `{"symbol":"usdc","rate":"0"}`, "the gas reserve would pay")
	ok("setTokenGasRate", `{"symbol":"usdc","rate":"1500000000"}`)
	ok("setProofFee", `{"asset":"usdc","amount":"76000"}`)
	if tl, err := admin.TimelockFor("setTokenRateFeed"); err != nil || tl != admin.TimelockOperational {
		t.Fatalf("setTokenRateFeed timelock %d, %v; want the operational one", tl, err)
	}
}

// updateTokenRate refuses without a proof, whoever calls it.
func TestTokenRate_ExportNeedsAProof(t *testing.T) {
	sdk.ResetTestStateStore()
	for _, in := range []string{`{}`, `{"symbol":"usdc"}`, `{"symbol":"usdc","block_height":5}`, `{"symbol":"usdc","storage_proof":"AA=="}`, `x`} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("%s accepted", in)
				}
			}()
			updateTokenRate(&in)
		}()
	}
}

// getInfo tells the fee from the newest header when none is fresh, marked stale.
func TestGetInfo_StaleFeeIsMarked(t *testing.T) {
	sdk.ResetStubState()
	sdk.ResetTestStateStore()
	hdr := (&blocklist.EthBlockHeader{BlockNumber: 100, BaseFeePerGas: 1e9, GasLimit: 30_000_000, Timestamp: 1_790_000_000, ChainId: 1}).Serialize()
	have := true
	sdk.StateSetObject(constants.VerifierContractIdKey, "vsc1verifierstub")
	sdk.StubSetContractReadResponder(func(_, key string) *string {
		h := "100"
		if key == "h" && have {
			return &h
		} else if key == "b-100" && have {
			return &hdr
		}
		return nil
	})
	defer sdk.ResetStubState()
	read := func(ts string) (r struct {
		Fee   string `json:"payout_gas_fee"`
		Wei   string `json:"payout_gas_wei"`
		Stale string `json:"stale"`
	}) {
		sdk.StubSetEnvJSON(`{"contract.id":"contract:test","msg.caller":"hive:a","msg.sender":"hive:a","block.timestamp":"` + ts + `"}`)
		in := `{"symbol":"eth","fees":true,"gas_limit":25200}`
		if err := json.Unmarshal([]byte(*getInfo(&in)), &r); err != nil {
			t.Fatal(err)
		}
		return
	}
	want := new(big.Int).Mul(big.NewInt(25_200), big.NewInt(2_000_000_000)).String()
	if r := read("2026-09-21T14:14:00"); r.Fee != want || r.Wei != want || r.Stale != "" { // 1,790,000,000 is 14:13:20
		t.Fatalf("fresh: %+v", r)
	}
	if r := read("2026-09-22T14:14:00"); r.Fee != want || r.Wei != want || r.Stale != "1" {
		t.Fatalf("a day old: %+v", r)
	}
	have = false
	if r := read("2026-09-21T14:14:00"); r.Fee != "" || r.Wei != "" || r.Stale != "" {
		t.Fatalf("no header: %+v", r)
	}
}
