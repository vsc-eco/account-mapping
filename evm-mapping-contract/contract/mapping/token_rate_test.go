package mapping

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"evm-mapping-contract/contract/blocklist"
	"evm-mapping-contract/contract/constants"
	"evm-mapping-contract/contract/crypto"
	"evm-mapping-contract/contract/rlp"
	"evm-mapping-contract/sdk"
)

// TOKEN-RATE-1 and the fee rules that rest on it.

const trPool = "0x88e6A0c2dDD26FEEb64F039a2c41296FcB3f5640"

func trAddr(t *testing.T, s string) [20]byte {
	t.Helper()
	a, err := crypto.HexToAddress(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// rateWorld is a bridge with usdc fed from trPool, at rate to start from.
func rateWorld(t *testing.T, rate int64) *migWorld {
	t.Helper()
	w := newMigWorld(t)
	SetProofFee("eth", big.NewInt(50_000_000_000_000))
	SetTokenGasRate("usdc", big.NewInt(rate))
	if err := SetTokenRateFeed(&SetTokenRateFeedParams{Symbol: "usdc", Pool: trPool}); err != nil {
		t.Fatal(err)
	}
	return w
}

// slot0For is a slot0 word of a USDC/WETH pool at rate usdc units per ETH, with
// the tick and flags above the price set.
func slot0For(rate int64) *big.Int {
	oneEth := new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)
	sq := new(big.Int).Lsh(oneEth, 192)
	sq.Div(sq, big.NewInt(rate))
	return new(big.Int).Or(sq.Sqrt(sq), new(big.Int).Lsh(big.NewInt(0x0100d3), 200))
}

// poolState plants a header whose state holds contract addr with word at slot,
// and returns its account proof and the storage proof.
func (w *migWorld) poolState(addr [20]byte, slot byte, word *big.Int) (*AccountProof, string) {
	key := func(s byte) []byte { k := make([]byte, 32); k[31] = s; return nibbles(crypto.Keccak256(k)) }
	root, nodes := trie([]trieKV{{key(slot), rlp.EncodeBytes(word.Bytes())}, {key(slot + 1), rlp.EncodeBytes([]byte{7})}})
	return w.stateWith(addr, root), base64.StdEncoding.EncodeToString(nodes)
}

func updateRate(acct *AccountProof, storage string) (string, error) {
	if _, err := HandleUpdateTokenRate(&UpdateTokenRateParams{Symbol: "usdc", Account: acct}); err != nil {
		return "", err
	}
	return HandleUpdateTokenRate(&UpdateTokenRateParams{Symbol: "usdc", BlockHeight: acct.BlockHeight, StorageProof: storage})
}

func (w *migWorld) setRate(rate int64) error {
	acct, sp := w.poolState(trAddr(w.t, trPool), 0, slot0For(rate))
	_, err := updateRate(acct, sp)
	return err
}

func near(a *big.Int, want, tol int64) bool {
	return a.IsInt64() && a.Int64() >= want-tol && a.Int64() <= want+tol
}

// The real pool at a real mainnet block: the proofs verify against that block's
// state root and the price is Chainlink's at the same block.
func TestRate_MainnetPool(t *testing.T) {
	raw, err := os.ReadFile("testdata/usdc_eth_pool_mainnet.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		Pool      string `json:"pool"`
		Block     uint64 `json:"block"`
		StateRoot string `json:"state_root"`
		Chainlink int64  `json:"chainlink_usd_1e8"`
		Account   string `json:"account_proof"`
		Storage   string `json:"storage_proof"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	for _, oneCall := range []bool{false, true} {
		w := rateWorld(t, 1_800_000_000)
		var root [32]byte
		b, _ := hex.DecodeString(strings.TrimPrefix(fx.StateRoot, "0x"))
		copy(root[:], b)
		w.hdr(fx.Block, root, [32]byte{}, [32]byte{})
		acct := &AccountProof{BlockHeight: fx.Block, Proof: fx.Account}
		if oneCall {
			_, err = HandleUpdateTokenRate(&UpdateTokenRateParams{Symbol: "usdc", Account: acct, StorageProof: fx.Storage})
		} else {
			_, err = updateRate(acct, fx.Storage)
		}
		if err != nil {
			t.Fatalf("one call %v: %v", oneCall, err)
		}
		got, want := TokenGasRate("usdc"), fx.Chainlink/100
		if !near(got, want, want/200) {
			t.Fatalf("rate %s, Chainlink %d: more than 0.5%% apart", got, want)
		}
		// 0.00005 ETH at ~1,528.6 = 0.0765 USDC, rounded up.
		if pf := ProofFee("usdc"); !near(pf, got.Int64()/20_000, 1) {
			t.Fatalf("usdc proving fee %s, want eth's at the rate %s", pf, got)
		}
	}
}

func TestRate_BothPoolOrders(t *testing.T) {
	one := new(big.Int).Lsh(big.NewInt(1), 96)
	// token0 = the token (6 decimals), token1 = WETH, 2,000 per ETH: s^2/2^192
	// = 5e8 wei per unit.
	s := new(big.Int).Sqrt(new(big.Int).Mul(new(big.Int).Mul(one, one), big.NewInt(500_000_000)))
	if r, err := poolTokenRate(s, false); err != nil || !near(r, 2_000_000_000, 1) {
		t.Fatalf("token as token0: %v %v, want 2,000.000000", r, err)
	}
	// token0 = WETH: s^2/2^192 = 2e-9 units per wei.
	s = new(big.Int).Sqrt(new(big.Int).Div(new(big.Int).Mul(new(big.Int).Mul(one, one), big.NewInt(2)), big.NewInt(1_000_000_000)))
	if r, err := poolTokenRate(s, true); err != nil || !near(r, 2_000_000_000, 1) {
		t.Fatalf("WETH as token0: %v %v, want 2,000.000000", r, err)
	}
	// The lowest and highest prices a pool can hold neither pass as a rate of 0
	// nor panic.
	for _, hi := range []bool{false, true} {
		for _, v := range []*big.Int{big.NewInt(4295128739), new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 160), big.NewInt(1))} {
			if r, err := poolTokenRate(v, hi); err == nil && r.Sign() <= 0 {
				t.Fatalf("sqrt price %s gave the rate %s", v, r)
			}
		}
	}
	if _, err := poolTokenRate(new(big.Int).Lsh(big.NewInt(1), 200), false); err == nil {
		t.Fatal("a pool without a price gave a rate")
	}
}

// One update moves the rate by at most 20%, and later ones follow the rest.
func TestRate_StepsTowardAFarPrice(t *testing.T) {
	w := rateWorld(t, 1_800_000_000)
	// The first proof must confirm the owner's rate; until then the fee keeps
	// the bound of an owner-set rate.
	if err := w.setRate(1_000_000_000); err == nil || !strings.Contains(err.Error(), "too far from the proven") {
		t.Fatalf("a first price 44%% off the owner's rate: %v", err)
	}
	if fee := tokenGasFee("usdc", big.NewInt(1e18), 3_000_000); fee.Int64() != 1_500_000 || TokenGasRate("usdc").Int64() != 1_800_000_000 {
		t.Fatalf("unproven rate: fee %s, rate %s", fee, TokenGasRate("usdc"))
	}
	w.n += 5
	if err := w.setRate(1_800_000_000); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int64{1_440_000_000, 1_152_000_000, 1_000_000_000, 1_000_000_000} {
		w.n += 5
		if err := w.setRate(1_000_000_000); err != nil {
			t.Fatal(err)
		}
		if got := TokenGasRate("usdc"); !near(got, want, 2) {
			t.Fatalf("rate %s, want %d", got, want)
		}
	}
	if err := w.setRate(5_000_000_000); err != nil {
		t.Fatal(err)
	}
	if got := TokenGasRate("usdc"); !near(got, 1_200_000_000, 2) {
		t.Fatalf("rate %s after a jump to 5,000, want 1,200", got)
	}
}

// What must not set a price.
func TestRate_Refusals(t *testing.T) {
	pool := trAddr(t, trPool)
	other := [20]byte{0xaa, 19: 0x01}
	cases := []struct {
		name string
		run  func(w *migWorld) error
		want string
	}{
		{"another contract's account", func(w *migWorld) error {
			a, sp := w.poolState(other, 0, slot0For(1_500_000_000))
			_, err := updateRate(a, sp)
			return err
		}, "account proof"},
		{"another slot's word", func(w *migWorld) error {
			a, sp := w.poolState(pool, 4, slot0For(1_500_000_000))
			_, err := updateRate(a, sp)
			return err
		}, "pool price proof"},
		{"a storage proof of another pool", func(w *migWorld) error {
			_, sp := w.poolState(other, 0, slot0For(1_000_000))
			a, _ := w.poolState(pool, 0, slot0For(1_500_000_000))
			_, err := updateRate(a, sp)
			return err
		}, "pool price proof"},
		{"a changed price in a real proof", func(w *migWorld) error {
			a, sp := w.poolState(pool, 0, slot0For(1_500_000_000))
			b, _ := base64.StdEncoding.DecodeString(sp)
			i := strings.Index(string(b), string(slot0For(1_500_000_000).Bytes()))
			b[i+20] ^= 1
			_, err := updateRate(a, base64.StdEncoding.EncodeToString(b))
			return err
		}, "pool price proof"},
		{"a truncated proof", func(w *migWorld) error {
			a, sp := w.poolState(pool, 0, slot0For(1_500_000_000))
			b, _ := base64.StdEncoding.DecodeString(sp)
			_, err := updateRate(a, base64.StdEncoding.EncodeToString(b[:len(b)-3]))
			return err
		}, "pool price proof"},
		{"no root proven", func(w *migWorld) error {
			a, sp := w.poolState(pool, 0, slot0For(1_500_000_000))
			_, err := HandleUpdateTokenRate(&UpdateTokenRateParams{Symbol: "usdc", BlockHeight: a.BlockHeight, StorageProof: sp})
			return err
		}, "prove the pool's account"},
		{"the root of another block", func(w *migWorld) error {
			a, _ := w.poolState(pool, 0, slot0For(1_500_000_000))
			b, sp := w.poolState(pool, 0, slot0For(1_400_000_000))
			if _, err := HandleUpdateTokenRate(&UpdateTokenRateParams{Symbol: "usdc", Account: a}); err != nil {
				return err
			}
			_, err := HandleUpdateTokenRate(&UpdateTokenRateParams{Symbol: "usdc", BlockHeight: b.BlockHeight, StorageProof: sp})
			return err
		}, "prove the pool's account"},
		{"an older root over a newer one", func(w *migWorld) error {
			a, _ := w.poolState(pool, 0, slot0For(1_500_000_000))
			b, _ := w.poolState(pool, 0, slot0For(1_400_000_000))
			if _, err := HandleUpdateTokenRate(&UpdateTokenRateParams{Symbol: "usdc", Account: b}); err != nil {
				return err
			}
			_, err := HandleUpdateTokenRate(&UpdateTokenRateParams{Symbol: "usdc", Account: a})
			return err
		}, "or a newer one"},
		{"a block before the rate's", func(w *migWorld) error {
			a, sp := w.poolState(pool, 0, slot0For(1_500_000_000))
			if err := w.setRate(1_600_000_000); err != nil {
				return err
			}
			_, err := updateRate(a, sp)
			return err
		}, "prove a newer one"},
		{"the same block again", func(w *migWorld) error {
			a, sp := w.poolState(pool, 0, slot0For(1_700_000_000))
			if _, err := updateRate(a, sp); err != nil {
				return err
			}
			_, err := updateRate(a, sp)
			return err
		}, "prove a newer one"},
		{"a block over an hour old", func(w *migWorld) error {
			a, sp := w.poolState(pool, 0, slot0For(1_500_000_000))
			as(w.t, "hive:x", w.now.Add(time.Hour+time.Second))
			_, err := updateRate(a, sp)
			return err
		}, "old: prove a newer one"},
		{"a root proven in time, its price sent too late", func(w *migWorld) error {
			a, sp := w.poolState(pool, 0, slot0For(1_500_000_000))
			if _, err := HandleUpdateTokenRate(&UpdateTokenRateParams{Symbol: "usdc", Account: a}); err != nil {
				return err
			}
			as(w.t, "hive:x", w.now.Add(time.Hour+time.Second))
			_, err := HandleUpdateTokenRate(&UpdateTokenRateParams{Symbol: "usdc", BlockHeight: a.BlockHeight, StorageProof: sp})
			return err
		}, "old: prove a newer one"},
		{"an unknown header", func(w *migWorld) error {
			a, sp := w.poolState(pool, 0, slot0For(1_500_000_000))
			a.BlockHeight += 50
			_, err := updateRate(a, sp)
			return err
		}, "block"},
		{"paused", func(w *migWorld) error {
			a, sp := w.poolState(pool, 0, slot0For(1_500_000_000))
			sdk.StateSetObject(constants.PausedKey, "1")
			_, err := updateRate(a, sp)
			return err
		}, "paused"},
		{"no feed", func(w *migWorld) error {
			if err := SetTokenRateFeed(&SetTokenRateFeedParams{Symbol: "usdc"}); err != nil {
				return err
			}
			return w.setRate(1_500_000_000)
		}, "no price feed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := rateWorld(t, 1_800_000_000)
			w.t = t
			if err := tc.run(w); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%v, want %q", err, tc.want)
			}
			if r := TokenGasRate("usdc"); r.Cmp(big.NewInt(1_800_000_000)) != 0 && !strings.Contains(tc.name, "block") {
				t.Fatalf("a refused update left the rate at %s", r)
			}
		})
	}
	newMigWorld(t)
	for _, p := range []*SetTokenRateFeedParams{nil, {Symbol: "dai", Pool: trPool}, {Symbol: "usdc", Pool: "0x12"},
		{Symbol: "usdc", Pool: "0x0000000000000000000000000000000000000000"}, {Symbol: "usdc", Pool: trPool}} { // the last: no rate to start from
		if err := SetTokenRateFeed(p); err == nil {
			t.Fatalf("feed %+v accepted", p)
		}
	}
}

// ---- the fees that rest on it ----

func TestGasTip_IsAFifthOfTheBaseFeeWithinItsBounds(t *testing.T) {
	for base, want := range map[uint64]uint64{0: 5e8, 120_000_000: 5e8, 2_500_000_000: 5e8, 5_000_000_000: 1e9,
		10_000_000_000: 2e9, 367_000_000_000: 2e9, ^uint64(0): 2e9} {
		if got := gasTip(base); got != want {
			t.Errorf("base fee %d: tip %d, want %d", base, got, want)
		}
	}
}

// feeBridge is rpBridge at a base fee, with USDC fed at 1,500 per ETH and
// holdings of 100 USDC for each user.
func feeBridge(t *testing.T, baseFee uint64, users ...string) {
	t.Helper()
	rpBridge(t, new(big.Int).Mul(big.NewInt(2), big.NewInt(1e18)), users...)
	hdr := (&blocklist.EthBlockHeader{BlockNumber: 100, BaseFeePerGas: baseFee, GasLimit: 30_000_000,
		Timestamp: uint64(rpNow.Unix()) - 1, ChainId: 1}).Serialize()
	sdk.StubSetContractReadResponder(func(_, key string) *string {
		h := "100"
		switch key {
		case "h":
			return &h
		case "b-100":
			return &hdr
		}
		return nil
	})
	if err := RegisterTokenFull(1, [20]byte{19: 0xc0}, "USDC", 6, 3_000_000, 0, 100_000); err != nil {
		t.Fatal(err)
	}
	SetTokenGasRate("USDC", big.NewInt(1_500_000_000))
	if err := SetTokenRateFeed(&SetTokenRateFeedParams{Symbol: "USDC", Pool: trPool}); err != nil {
		t.Fatal(err)
	}
	f, _ := GetTokenRateFeed("USDC") // its first price is proven
	f.Block = 1
	putTokenRateFeed("USDC", f)
	for _, u := range users {
		IncBalance(u, "USDC", big.NewInt(100_000_000))
		TrackDeposit("USDC", big.NewInt(100_000_000), new(big.Int))
	}
}

func unmapUSDC(amount, maxFee string) (string, error) {
	return HandleUnmapERC20(&TransferParams{Amount: amount, To: qfTo, Asset: "USDC",
		TokenAddress: "0x00000000000000000000000000000000000000c0", MaxFee: maxFee}, [20]byte{1}, 1)
}

// In a gas spike the reserve used to pay all of a USDC payout's gas above 1.5
// USDC. A payout with a max_fee now pays its own gas, goes out at once, and the
// reserve is not left behind.
func TestSpike_APayoutPaysItsOwnGas(t *testing.T) {
	const base = 100_000_000_000
	feeBridge(t, base, rtRouter)
	reserve0 := getGasReserve()
	asContract(t, rtRouter, "hive:alice", rpNow)
	out, err := unmapUSDC("90000000", "10000000000000000")
	if err != nil || !strings.HasPrefix(out, "issued:") {
		t.Fatalf("%q %v", out, err)
	}
	ps := GetPendingSpend(0)
	// 65,000 x (150 + 2) gwei = 0.00988 ETH = 14.82 USDC.
	if fee := new(big.Int).Sub(big.NewInt(90_000_000), ps.Amount); fee.Cmp(big.NewInt(14_820_000)) != 0 {
		t.Fatalf("gas fee %s, want 14.82 USDC", fee)
	}
	tx, _, _, err := decodeUnsignedEIP1559(hexBytes(ps.UnsignedTxHex))
	_ = tx
	if err != nil {
		t.Fatal(err)
	}
	if tip, feeCap := signedFees(ps); tip != 2e9 || feeCap != 2*base+2e9 {
		t.Fatalf("signed tip %d cap %d", tip, feeCap)
	}
	u, f := spendGasShares(ps)
	finishWithdrawalGas(ps, u, f, 62_248, base+2e9, 101, 0) // a first-time holder
	cost := new(big.Int).Sub(reserve0, getGasReserve())
	paid := new(big.Int).Div(new(big.Int).Mul(big.NewInt(14_820_000), big.NewInt(1e18)), big.NewInt(1_500_000_000))
	if cost.Cmp(paid) > 0 {
		t.Fatalf("the reserve paid %s wei of gas, the payout covered %s", cost, paid)
	}
	ethInvariant(t, "after settlement")
}

// Without a max_fee nobody approved a fee: one above half the amount returns
// the payout to its sender in the same call. A limit the caller gave is all that
// counts otherwise, and a person's own withdrawal is theirs to decide.
func TestSpike_AFeeNobodyApprovedIsRefused(t *testing.T) {
	const base = 100_000_000_000 // 14.82 USDC, 0.003192 ETH at 21,000
	usdc := func(caller, amount, maxFee string) error {
		feeBridge(t, base, rtRouter, "hive:alice")
		if caller == rtRouter {
			asContract(t, rtRouter, "hive:alice", rpNow)
		} else {
			as(t, caller, rpNow)
		}
		_, err := unmapUSDC(amount, maxFee)
		return err
	}
	if err := usdc(rtRouter, "29000000", ""); err == nil || !strings.Contains(err.Error(), "above half the amount") {
		t.Fatalf("29 USDC without a max_fee: %v", err)
	}
	if err := usdc(rtRouter, "30000000", ""); err != nil {
		t.Fatalf("30 USDC without a max_fee: %v", err)
	}
	if err := usdc(rtRouter, "29000000", "9880000000000000"); err != nil {
		t.Fatalf("29 USDC within its max_fee: %v", err)
	}
	if err := usdc(rtRouter, "90000000", "9879999999999999"); err == nil || !strings.Contains(err.Error(), "above the max_fee") {
		t.Fatalf("one wei over the max_fee: %v", err)
	}
	if err := usdc("hive:alice", "29000000", ""); err != nil {
		t.Fatalf("an own withdrawal: %v", err)
	}
	if err := usdc("hive:alice", "14000000", ""); err == nil && GetPendingSpend(0) != nil {
		t.Fatal("a withdrawal its gas eats whole was sent")
	}

	const ethBase = 400_000_000_000 // 21,000 x 602 gwei = 0.012642 ETH
	eth := func(amount, maxFee string) error {
		feeBridge(t, ethBase, rtRouter)
		asContract(t, rtRouter, "hive:alice", rpNow)
		_, err := HandleUnmapETH(&TransferParams{Amount: amount, To: qfTo, Asset: "eth", DeductFee: true, MaxFee: maxFee, RefundTo: "hive:alice"}, [20]byte{1}, 1)
		return err
	}
	if err := eth("25000000000000000", ""); err == nil || !strings.Contains(err.Error(), "above half the amount") {
		t.Fatalf("0.025 ETH without a max_fee: %v", err)
	}
	if err := eth("26000000000000000", ""); err != nil {
		t.Fatalf("0.026 ETH without a max_fee: %v", err)
	}
	if err := eth("25000000000000000", "13000000000000000"); err != nil {
		t.Fatalf("0.025 ETH within its max_fee: %v", err)
	}
}

// A person's own USDC withdrawal sets aside the expected gas, not the signed
// maximum of the registered limit, and gets back what was not burned of it.
func TestOwnUSDCWithdrawal_GetsBackWhatWasNotBurned(t *testing.T) {
	feeBridge(t, 1e9, "hive:alice")
	reserve0 := getGasReserve()
	start := GetBalance("hive:alice", "USDC")
	if out, err := unmapUSDC("10000000", ""); err != nil || !strings.HasPrefix(out, "issued:") {
		t.Fatalf("%q %v", out, err)
	}
	ps := GetPendingSpend(0)
	// 65,000 x 2 gwei = 0.00013 ETH = 0.195 USDC.
	if fee := new(big.Int).Sub(big.NewInt(10_000_000), ps.Amount); fee.Cmp(big.NewInt(195_000)) != 0 {
		t.Fatalf("set aside %s, want 0.195 USDC", fee)
	}
	u, f := spendGasShares(ps)
	if u.Cmp(big.NewInt(130_000_000_000_000)) != 0 || f.Cmp(big.NewInt(195_000)) != 0 {
		t.Fatalf("recorded %s wei for %s", u, f)
	}
	finishWithdrawalGas(ps, u, f, 45_000, 1_500_000_000, 101, 0)
	// 45,000 x 1.5 gwei = 0.0000675 ETH = 0.10125 USDC burned: 0.09375 back.
	if got := new(big.Int).Sub(GetBalance("hive:alice", "USDC"), new(big.Int).Sub(start, big.NewInt(10_000_000))); got.Cmp(big.NewInt(93_750)) != 0 {
		t.Fatalf("refunded %s, want 0.09375 USDC", got)
	}
	if got := GetBalance(constants.TokenGasFeeRecipient, "USDC"); got.Cmp(big.NewInt(101_250)) != 0 {
		t.Fatalf("the operator kept %s, want the 0.10125 USDC that was burned", got)
	}
	if got := new(big.Int).Sub(reserve0, getGasReserve()); got.Cmp(big.NewInt(67_500_000_000_000)) != 0 {
		t.Fatalf("the reserve paid %s, want the real cost", got)
	}
	if GetBalance("hive:alice", "eth").Cmp(ethWei(10_000)) != 0 {
		t.Fatalf("ETH moved: %s", GetBalance("hive:alice", "eth"))
	}
	ethInvariant(t, "after settlement")

	// It burned more than was set aside (the base fee doubled): nothing back,
	// nothing taken on top.
	feeBridge(t, 1e9, "hive:alice")
	if _, err := unmapUSDC("10000000", ""); err != nil {
		t.Fatal(err)
	}
	ps = GetPendingSpend(0)
	before := GetBalance("hive:alice", "USDC")
	u, f = spendGasShares(ps)
	finishWithdrawalGas(ps, u, f, 62_248, 2_500_000_000, 101, 0)
	if GetBalance("hive:alice", "USDC").Cmp(before) != 0 {
		t.Fatal("a refund although all of it was burned")
	}
}

// ---- re-signing a stuck withdrawal ----

// Every repeat is one a node holding the last version accepts: both fees at
// least 10% up, until the tip reaches its ceiling.
func TestResign_EveryRepeatReplacesTheLast(t *testing.T) {
	defer sdk.ResetStubState()
	w := newRollWorld(t)
	setReserve("100000000000000000")
	ps := GetPendingSpend(0)
	prepaidAt4Gwei(t, ps)
	StorePendingSpend(*ps)
	w.last = 100 + constants.WithdrawalRollWindow
	w.header(w.last, [32]byte{}, [32]byte{})
	lastTip, lastCap := signedFees(GetPendingSpend(0))
	steps := 0
	for ; steps < 40; steps++ {
		if err := w.roll(); err != nil {
			t.Fatal(err)
		}
		tip, feeCap := signedFees(GetPendingSpend(0))
		if tip > constants.MaxResignGasTip {
			t.Fatalf("roll %d: tip %d over the ceiling", steps, tip)
		}
		if tip < lastTip {
			break // past the ceiling: the plain price
		}
		// go-ethereum: threshold = old x (100 + 10) / 100 on both.
		if tip < lastTip*110/100 || feeCap < lastCap*110/100 {
			t.Fatalf("roll %d: tip %d -> %d, cap %d -> %d: under the 10%% a node asks for", steps, lastTip, tip, lastCap, feeCap)
		}
		lastTip, lastCap = tip, feeCap
		w.l2 += constants.ReplaceWithdrawalCooldown
		w.caller("hive:carol")
	}
	if steps < 10 || steps > 20 {
		t.Fatalf("the ceiling was reached after %d rolls", steps)
	}
	if tip, feeCap := signedFees(GetPendingSpend(0)); tip != constants.ResignGasTip || feeCap != 7e9 {
		t.Fatalf("past the ceiling: tip %d cap %d, want the plain 4 and 7 gwei", tip, feeCap)
	}
	// What a stranger rolling to the ceiling could make the bridge burn.
	if worst := new(big.Int).Mul(big.NewInt(21_000), big.NewInt(1e9+int64(constants.MaxResignGasTip))); worst.Cmp(big.NewInt(400_000_000_000_000)) > 0 {
		t.Fatalf("a roll at the ceiling burns %s", worst)
	}
}

func TestResign_UnreadableLastVersionGivesThePlainPrice(t *testing.T) {
	defer sdk.ResetStubState()
	newRollWorld(t)
	setReserve("100000000000000000")
	for _, h := range []string{"", "zz", "02", "01c0", "02c0", "02" + strings.Repeat("ff", 40)} {
		ps := GetPendingSpend(0)
		ps.UnsignedTxHex = h
		if tip, feeCap, err := resignFees(ps, 21_000, 1e9); err != nil || tip != constants.ResignGasTip || feeCap != 7e9 {
			t.Fatalf("last version %q: %d %d %v", h, tip, feeCap, err)
		}
	}
	ps := GetPendingSpend(0)
	if _, _, err := resignFees(ps, 21_000, ^uint64(0)); err == nil {
		t.Fatal("a base fee that overflows the cap was signed")
	}
}

// What a user approved is the limit of the payout, not of each try: a payout
// sent again after a roll may cost what its max_fee has left, and goes back to
// its sender when that no longer pays for a send.
func TestResend_KeepsWhatIsLeftOfTheLimit(t *testing.T) {
	const base = 1_000_000_000 // 21,000 x 2 gwei = 0.000042 ETH a send
	fee := big.NewInt(42_000_000_000_000)
	send := func(maxFee string) *PendingSpend {
		feeBridge(t, base, rtRouter)
		asContract(t, rtRouter, "hive:alice", rpNow)
		if _, err := HandleUnmapETH(&TransferParams{Amount: "50000000000000000", To: qfTo, Asset: "eth", DeductFee: true, MaxFee: maxFee, RefundTo: "hive:alice", ReturnAsset: "hbd", ReturnMin: "1"}, [20]byte{1}, 1); err != nil {
			t.Fatal(err)
		}
		return GetPendingSpend(0)
	}
	again := func(ps *PendingSpend) (*PendingSpend, *QueuedWithdrawal) {
		refundDroppedWithdrawal(ps, 1)
		head, _ := QueueBounds()
		q := GetQueued(head)
		SetPendingNonce(1)
		SetConfirmedNonce(1)
		drainWith(1, [20]byte{1}, 8)
		return GetPendingSpend(1), q
	}
	ps := send("100000000000000") // pays for two sends, not three
	if left := new(big.Int).Sub(big.NewInt(100_000_000_000_000), fee); ps.MaxFee == nil || ps.MaxFee.Cmp(left) != 0 {
		t.Fatalf("left of the limit %v, want %s", ps.MaxFee, left)
	}
	second, q := again(ps)
	if q == nil || q.MaxFee == nil || q.MaxFee.Cmp(ps.MaxFee) != 0 || second == nil || second.MaxFee.Cmp(big.NewInt(16_000_000_000_000)) != 0 {
		t.Fatalf("second send %+v from %+v", second, q)
	}
	ps = send("42000000000000") // the fee exactly: one send
	if ps.MaxFee == nil || ps.MaxFee.Sign() != 0 {
		t.Fatalf("left of an exact limit: %v", ps.MaxFee)
	}
	if second, _ := again(ps); second != nil {
		t.Fatalf("sent again past the limit: %+v", second)
	}
	if QueueLen() != 0 || getHeldReturn(0) == nil || getHeldReturn(0).To != "hive:alice" {
		t.Fatalf("queue %d, held %+v: want it on its way back to its sender", QueueLen(), getHeldReturn(0))
	}
	if ps = send(""); ps.MaxFee != nil {
		t.Fatalf("a payout without a limit got one: %s", ps.MaxFee)
	}
	if second, _ := again(ps); second == nil || second.MaxFee != nil {
		t.Fatalf("a payout without a limit was not sent again: %+v", second)
	}

	feeBridge(t, base, rtRouter)
	asContract(t, rtRouter, "hive:alice", rpNow)
	if _, err := unmapUSDC("30000000", "200000000000000"); err != nil {
		t.Fatal(err)
	}
	if u := GetPendingSpend(0); u.MaxFee == nil || u.MaxFee.Cmp(big.NewInt(70_000_000_000_000)) != 0 { // 200,000 - 65,000 x 2 gwei
		t.Fatalf("USDC: left of the limit %v", u.MaxFee)
	}
	as(t, "hive:alice", rpNow)
	feeBridge(t, base, "hive:alice")
	if _, err := unmapUSDC("30000000", "200000000000000"); err != nil {
		t.Fatal(err)
	}
	if u := GetPendingSpend(0); u.MaxFee != nil {
		t.Fatalf("an own withdrawal is never sent again and keeps no limit: %s", u.MaxFee)
	}
}

// A refund on its way home has no sender to go back to: in a gas spike it goes
// out at once less its gas, however much of it that is.
func TestSpike_ARefundHomeIsNotHeldBack(t *testing.T) {
	const base = 400_000_000_000 // 0.012642 ETH for 21,000
	_, did, addr := ohSender()
	feeBridge(t, base, did, "hive:keeper")
	SetRelayer("hive:keeper")
	ohHold(did, big.NewInt(2e16)) // 0.02 ETH: over half goes to gas
	as(t, "hive:keeper", rpNow)
	if out, err := HandleSendHome("address="+addr+"&asset=eth&owed=1", [20]byte{1}, 1); err != nil || !strings.HasPrefix(out, "issued:") {
		t.Fatalf("an owed refund in a gas spike: %q %v", out, err)
	}
	if ps := GetPendingSpend(0); ps == nil || ps.Amount.Sign() <= 0 || getOwedHome(did, "eth").Sign() != 0 {
		t.Fatalf("owed send %+v, still owed %s", ps, getOwedHome(did, "eth"))
	}
	if !overUnstatedLimit(&QueuedWithdrawal{Payout: true, From: rtRouter, Amount: big.NewInt(100)}, big.NewInt(51)) ||
		overUnstatedLimit(&QueuedWithdrawal{Payout: true, From: constants.PayoutReturnHoldAccount, Amount: big.NewInt(100)}, big.NewInt(51)) {
		t.Fatal("only a swap's own payout goes back to its sender")
	}
}
