package mapping

import (
	"math/big"
	"strings"
	"testing"

	"evm-mapping-contract/contract/constants"
	"evm-mapping-contract/contract/crypto"
	"evm-mapping-contract/sdk"
)

// USDCSWAP-1: a deposit through MagiDeposit carries routing instructions in its
// recipient field, so an ERC-20 (USDC) deposit can swap on arrival — the thing
// a native-ETH deposit has had since review6 through its calldata.
//
// Why this is the depositor's intent and not a relayer's: the string is a
// parameter of MagiDeposit.deposit/depositToken, inside the depositor's own
// signed L1 transaction, and it reaches Magi inside the Deposit log of a
// receipt proven against the stored header. That is the same binding the
// native path relies on (signed calldata), and strictly stronger than the
// relayer-supplied params.Instructions removed in a9fa547, which no depositor
// ever signed.

// routerWatch points the contract at a stub router and records what it is sent.
func routerWatch(t *testing.T) *[]string {
	t.Helper()
	sdk.StateSetObject(constants.RouterContractIdKey, "vsc1router")
	sent := &[]string{}
	sdk.StubSetContractCallResponder(func(contractId, method, payload string) *string {
		*sent = append(*sent, payload)
		ok := `{"ok":true,"result":"{}"}`
		return &ok
	})
	return sent
}

func TestUSDCSWAP1_TokenDepositSwapsThroughTheRouter(t *testing.T) {
	w := newRP7World(t)
	sent := routerWatch(t)
	dc := DepositContractAddress(rp7Vault)
	n, _, nodes := w.mine(1,
		transferLog(rp7USDC, rp7User, rp7Vault, 3_000_000),
		depositLog(dc, rp7User, rp7USDC, big.NewInt(3_000_000), "swap_to=hive:bob&asset_out=hbd&min_amount_out=1&destination_chain=MAGI"))
	if err := mapContract(n, nodes, 1); err != nil {
		t.Fatalf("contract map: %v", err)
	}
	if len(*sent) != 1 {
		t.Fatalf("router called %d times, want once: %v", len(*sent), *sent)
	}
	for _, want := range []string{`"asset_in":"USDC"`, `"amount_in":"3000000"`, `"asset_out":"hbd"`,
		`"recipient":"hive:bob"`, `"min_amount_out":"1"`, `"destination_chain":"MAGI"`} {
		if !strings.Contains((*sent)[0], want) {
			t.Errorf("router payload %s\n\tmissing %s", (*sent)[0], want)
		}
	}
	// The funds went into the swap, not onto a ledger balance.
	if got := GetBalance("hive:bob", "USDC"); got.Sign() != 0 {
		t.Errorf("hive:bob was credited %s USDC as well as swapped", got)
	}
	if got := GetBalance(crypto.AddressToDID(rp7User), "USDC"); got.Sign() != 0 {
		t.Errorf("the depositor was credited %s USDC as well as swapped", got)
	}
	// Supply is still booked exactly once, by the deposit.
	if s := GetSupply("USDC"); s.Active.Cmp(big.NewInt(3_000_000)) != 0 {
		t.Errorf("supply %+v, want 3000000 active", s)
	}
	if err := mapContract(n, nodes, 1); err == nil || !strings.Contains(err.Error(), "already processed") {
		t.Fatalf("mapped twice: %v", err)
	}
	if len(*sent) != 1 {
		t.Fatalf("the repeat map reached the router again: %v", *sent)
	}
}

func TestUSDCSWAP1_ETHThroughMagiDepositSwapsToo(t *testing.T) {
	w := newRP7World(t)
	sent := routerWatch(t)
	n, _, nodes := w.mine(1, depositLog(DepositContractAddress(rp7Vault), rp7User, [20]byte{},
		big.NewInt(1e18), "swap_to=hive:bob&asset_out=hbd&min_amount_out=1&destination_chain=MAGI"))
	if err := mapContract(n, nodes, 0); err != nil {
		t.Fatalf("contract map: %v", err)
	}
	if len(*sent) != 1 || !strings.Contains((*sent)[0], `"asset_in":"eth"`) ||
		!strings.Contains((*sent)[0], `"amount_in":"1000000000000000000"`) {
		t.Fatalf("router payloads %v, want one eth swap of the whole deposit", *sent)
	}
	if got := GetBalance("hive:bob", "eth"); got.Sign() != 0 {
		t.Errorf("hive:bob was credited %s wei as well as swapped", got)
	}
}

// RP-7 regression: a recipient that is a bare identity keeps its old meaning.
func TestUSDCSWAP1_BareIdentityRecipientIsStillADepositTo(t *testing.T) {
	for _, tc := range []struct{ name, recipient, asset string }{
		{"a hive account", "hive:bob", "USDC"},
		{"a DID", crypto.AddressToDID([20]byte{0: 0xb0, 19: 0x0b}), "USDC"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newRP7World(t)
			sent := routerWatch(t)
			dc := DepositContractAddress(rp7Vault)
			n, _, nodes := w.mine(1,
				transferLog(rp7USDC, rp7User, rp7Vault, 3_000_000),
				depositLog(dc, rp7User, rp7USDC, big.NewInt(3_000_000), tc.recipient))
			if err := mapContract(n, nodes, 1); err != nil {
				t.Fatalf("contract map: %v", err)
			}
			if got := GetBalance(tc.recipient, tc.asset); got.Cmp(big.NewInt(3_000_000)) != 0 {
				t.Fatalf("%s has %s %s, want 3000000", tc.recipient, got, tc.asset)
			}
			if len(*sent) != 0 {
				t.Fatalf("a bare recipient reached the router: %v", *sent)
			}
			// An explicit destination is not refundable (deposit_to semantics).
			if r := getRefundable(tc.recipient, tc.asset); r != nil && r.Sign() != 0 {
				t.Fatalf("%s was marked refundable %s; a named recipient is explicit", tc.recipient, r)
			}
		})
	}
}

// EXPLICIT-1 (owner 12-02, replaces A5's credit-the-depositor): a recipient that
// asks for nothing usable is owed home and refunded on Ethereum; it is never
// credited to the depositor's own Magi account.
func TestUSDCSWAP1_UnusableRecipientIsOwedHome(t *testing.T) {
	for _, recipient := range []string{"not an address", "bob-hive:mallory",
		"deposit_to=not an address", "asset_out=hbd&min_amount_out=1", "x=1"} {
		w := newRP7World(t)
		sent := routerWatch(t)
		dc := DepositContractAddress(rp7Vault)
		n, _, nodes := w.mine(1,
			transferLog(rp7USDC, rp7User, rp7Vault, 3_000_000),
			depositLog(dc, rp7User, rp7USDC, big.NewInt(3_000_000), recipient))
		if err := mapContract(n, nodes, 1); err != nil {
			t.Fatalf("%q: contract map: %v", recipient, err)
		}
		did := crypto.AddressToDID(rp7User)
		if got := GetBalance(did, "USDC"); got.Sign() != 0 {
			t.Errorf("%q: the depositor was credited %s USDC on Magi, want owed home", recipient, got)
		}
		if len(*sent) != 0 {
			t.Errorf("%q: reached the router: %v", recipient, *sent)
		}
		if got := GetBalance(constants.OwedHomeHoldAccount, "USDC"); got.Cmp(big.NewInt(3_000_000)) != 0 {
			t.Errorf("%q: owed-home holds %s USDC, want the whole 3000000", recipient, got)
		}
	}
}

// A swap_to= that cannot run is held and owed home, never quietly credited:
// the depositor asked for a payout somewhere and did not get it.
func TestUSDCSWAP1_AnUnrunnableSwapIsOwedHome(t *testing.T) {
	for _, recipient := range []string{
		"swap_to=hive:bob",                  // no asset_out, no floor
		"swap_to=hive:bob&asset_out=hbd",    // no floor (RP-8)
		"swap_to=hive:bob&min_amount_out=1", // no asset_out
	} {
		w := newRP7World(t)
		sent := routerWatch(t)
		dc := DepositContractAddress(rp7Vault)
		n, _, nodes := w.mine(1,
			transferLog(rp7USDC, rp7User, rp7Vault, 3_000_000),
			depositLog(dc, rp7User, rp7USDC, big.NewInt(3_000_000), recipient))
		if err := mapContract(n, nodes, 1); err != nil {
			t.Fatalf("%q: contract map: %v", recipient, err)
		}
		if len(*sent) != 0 {
			t.Errorf("%q: reached the router: %v", recipient, *sent)
		}
		if got := GetBalance(constants.OwedHomeHoldAccount, "USDC"); got.Cmp(big.NewInt(3_000_000)) != 0 {
			t.Errorf("%q: owed-home holds %s USDC, want 3000000", recipient, got)
		}
		if got := GetBalance(crypto.AddressToDID(rp7User), "USDC"); got.Sign() != 0 {
			t.Errorf("%q: the depositor was credited %s USDC as well as held", recipient, got)
		}
	}
}

// RP-8 on this path: swap instructions without a floor are not swapped. The
// deposit is owed home instead of credited, as on the native path.
func TestUSDCSWAP1_SwapWithoutAFloorIsOwedHomeNotSwapped(t *testing.T) {
	w := newRP7World(t)
	sent := routerWatch(t)
	dc := DepositContractAddress(rp7Vault)
	n, _, nodes := w.mine(1,
		transferLog(rp7USDC, rp7User, rp7Vault, 3_000_000),
		depositLog(dc, rp7User, rp7USDC, big.NewInt(3_000_000), "swap_to=hive:bob&asset_out=hbd"))
	if err := mapContract(n, nodes, 1); err != nil {
		t.Fatalf("contract map: %v", err)
	}
	if len(*sent) != 0 {
		t.Fatalf("a floorless swap reached the router: %v", *sent)
	}
	if got := GetBalance(constants.OwedHomeHoldAccount, "USDC"); got.Cmp(big.NewInt(3_000_000)) != 0 {
		t.Fatalf("the owed-home account holds %s USDC, want 3000000", got)
	}
	if got := GetBalance(crypto.AddressToDID(rp7User), "USDC"); got.Sign() != 0 {
		t.Fatalf("the depositor was credited %s USDC as well as held", got)
	}
}

// MAP-CEI-1 on this path: both observed slots are claimed before the router is
// called, so a contract the router reaches that calls map again with the same
// deposit finds it processed and cannot credit or book it twice.
func TestUSDCSWAP1_ARouterReenteringMapCannotCreditTheTokenDepositTwice(t *testing.T) {
	w := newRP7World(t)
	dc := DepositContractAddress(rp7Vault)
	n, receipt, nodes := w.mine(1,
		transferLog(rp7USDC, rp7User, rp7Vault, 3_000_000),
		depositLog(dc, rp7User, rp7USDC, big.NewInt(3_000_000), "swap_to=hive:bob&asset_out=hbd&min_amount_out=1&destination_chain=MAGI"))

	sdk.StateSetObject(constants.RouterContractIdKey, "vsc1router")
	calls := 0
	var viaContract, viaERC20 error
	sdk.StubSetContractCallResponder(func(contractId, method, payload string) *string {
		calls++
		if calls == 1 {
			viaContract = mapContract(n, nodes, 1)
			viaERC20 = mapERC20(n, receipt, nodes, 0)
		}
		ok := `{"ok":true,"result":"{}"}`
		return &ok
	})
	if err := mapContract(n, nodes, 1); err != nil {
		t.Fatalf("the deposit itself: %v", err)
	}
	if calls != 1 {
		t.Fatalf("the router was called %d times", calls)
	}
	if viaContract == nil || !strings.Contains(viaContract.Error(), "already processed") {
		t.Errorf("re-entrant contract map: %v, want refused as already processed", viaContract)
	}
	if viaERC20 == nil || !strings.Contains(viaERC20.Error(), "already processed") {
		t.Errorf("re-entrant erc20 map of the paying Transfer: %v, want refused as already processed", viaERC20)
	}
	if s := GetSupply("USDC"); s.Active.Cmp(big.NewInt(3_000_000)) != 0 {
		t.Errorf("supply %+v, want 3000000 active booked once", s)
	}
}

// deposit_to= through the instruction grammar reaches the same place a bare
// recipient does, and can be combined with a swap.
func TestUSDCSWAP1_DepositToInTheGrammarRedirects(t *testing.T) {
	w := newRP7World(t)
	sent := routerWatch(t)
	dc := DepositContractAddress(rp7Vault)
	n, _, nodes := w.mine(1,
		transferLog(rp7USDC, rp7User, rp7Vault, 3_000_000),
		depositLog(dc, rp7User, rp7USDC, big.NewInt(3_000_000), "deposit_to=hive:bob"))
	if err := mapContract(n, nodes, 1); err != nil {
		t.Fatalf("contract map: %v", err)
	}
	if got := GetBalance("hive:bob", "USDC"); got.Cmp(big.NewInt(3_000_000)) != 0 {
		t.Fatalf("hive:bob has %s USDC, want 3000000", got)
	}
	if len(*sent) != 0 {
		t.Fatalf("reached the router: %v", *sent)
	}
}

// MED-66: the instruction cap applies to a recipient string too, so a long
// recipient cannot make the map do unbounded work.
func TestUSDCSWAP1_TooManyInstructionsRouteNothing(t *testing.T) {
	w := newRP7World(t)
	sent := routerWatch(t)
	dc := DepositContractAddress(rp7Vault)
	parts := []string{"swap_to=hive:bob", "asset_out=hbd", "min_amount_out=1"}
	for len(parts) <= constants.MaxDepositInstructions {
		parts = append(parts, "x=1") // short, so the string still fits the recipient cap
	}
	if joined := strings.Join(parts, "&"); len(joined) > constants.MaxDepositRecipientLen {
		t.Fatalf("the over-cap case needs %d bytes, past MagiDeposit's %d-byte recipient bound, so it could not be sent at all",
			len(joined), constants.MaxDepositRecipientLen)
	}
	n, _, nodes := w.mine(1,
		transferLog(rp7USDC, rp7User, rp7Vault, 3_000_000),
		depositLog(dc, rp7User, rp7USDC, big.NewInt(3_000_000), strings.Join(parts, "&")))
	if err := mapContract(n, nodes, 1); err != nil {
		t.Fatalf("contract map: %v", err)
	}
	if len(*sent) != 0 {
		t.Fatalf("an over-cap recipient reached the router: %v", *sent)
	}
	if got := GetBalance(crypto.AddressToDID(rp7User), "USDC"); got.Sign() != 0 {
		t.Fatalf("the depositor was credited %s USDC on Magi, want owed home (EXPLICIT-1)", got)
	}
	if got := GetBalance(constants.OwedHomeHoldAccount, "USDC"); got.Cmp(big.NewInt(3_000_000)) != 0 {
		t.Fatalf("owed-home holds %s USDC, want the whole 3000000", got)
	}
}

// The recipient field is bounded at 128 bytes by MagiDeposit itself
// (MaxDepositRecipientLen mirrors the Solidity bound), and a zero-length one is
// refused at parse. That bound is the instruction budget, and it is why an
// Ethereum payout has to name its address in the bare 0x form: spelled as a
// full did:pkh:eip155:1: DID the same instruction needs 135 bytes and cannot be
// sent. normalizeAddressInstruction is what makes the 0x form safe to accept.
func TestUSDCSWAP1_TheRecipientBoundIsTheInstructionBudget(t *testing.T) {
	const (
		hivePayout = "swap_to=hive:bob&asset_out=hbd&min_amount_out=1&destination_chain=HIVE"
		magiPayout = "swap_to=hive:alice&asset_out=hbd&min_amount_out=1000000&destination_chain=MAGI"
		ethBare    = "swap_to=0x742d35Cc6634C0532925a3b844Bc454e4438f44e&asset_out=eth&min_amount_out=1000000000000000&destination_chain=ETH"
		ethAsDID   = "swap_to=did:pkh:eip155:1:0x742d35Cc6634C0532925a3b844Bc454e4438f44e&asset_out=eth&min_amount_out=1000000000000000&destination_chain=ETH"
	)
	for _, tc := range []struct {
		name, instr string
		fits        bool
	}{
		{"a Hive payout", hivePayout, true},
		{"a Magi payout", magiPayout, true},
		{"an Ethereum payout naming the bare address", ethBare, true},
		{"an Ethereum payout spelling it as a DID", ethAsDID, false},
	} {
		if got := len(tc.instr) <= constants.MaxDepositRecipientLen; got != tc.fits {
			t.Errorf("%s is %d bytes; fits the %d-byte bound = %v, want %v",
				tc.name, len(tc.instr), constants.MaxDepositRecipientLen, got, tc.fits)
		}
	}
	// A zero-length recipient never reaches routing.
	w := newRP7World(t)
	n, _, nodes := w.mine(1, depositLog(DepositContractAddress(rp7Vault), rp7User, [20]byte{}, big.NewInt(1e18), ""))
	if err := mapContract(n, nodes, 0); err == nil || !strings.Contains(err.Error(), "not a Deposit log") {
		t.Fatalf("an empty recipient: %v, want refused at parse", err)
	}
}

// The bare 0x form of an Ethereum address names the identity it stands for, so
// an Ethereum payout fits the 128-byte recipient bound (see
// TestUSDCSWAP1_TheRecipientBoundIsTheInstructionBudget). It is turned into a
// DID by re-deriving it, so the result is EIP-55 checksummed whatever case
// arrived -- and ALLOW-1 stays closed, because a hive: account is untouched.
func TestUSDCSWAP1_NamedIdentityAcceptsTheBare0xForm(t *testing.T) {
	const addr = "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"
	canon := "did:pkh:eip155:1:" + addr
	for _, tc := range []struct {
		in, want string
		ok       bool
	}{
		{addr, canon, true},
		{strings.ToLower(addr), canon, true},                      // re-derived, not pasted
		{strings.ToUpper("0x") + addr[2:], canon, true},           // 0X prefix
		{strings.ToLower(canon), canon, true},                     // a DID in the wrong case
		{canon, canon, true},                                      //
		{"hive:bob", "hive:bob", true},                            //
		{"hive:Alice", "", false},                                 // ALLOW-1: still refused
		{"bob-hive:mallory", "", false},                           //
		{"not an address", "", false},                             //
		{"0xZZ2d35Cc6634C0532925a3b844Bc454e4438f44e", "", false}, // 42 chars, not hex
		{"0x742d", "", false},                                     // too short
	} {
		got, ok := namedIdentity(tc.in)
		if ok != tc.ok || (tc.ok && got != tc.want) {
			t.Errorf("namedIdentity(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

// End to end: a USDC deposit asking to be paid out on Ethereum, named in the
// bare 0x form, reaches the router with a canonical DID recipient.
func TestUSDCSWAP1_EthereumPayoutByBareAddress(t *testing.T) {
	const addr = "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"
	instr := "swap_to=" + strings.ToLower(addr) + "&asset_out=eth&min_amount_out=1000000000000000&destination_chain=ETH"
	if len(instr) > constants.MaxDepositRecipientLen {
		t.Fatalf("the instruction needs %d bytes, past the %d-byte bound", len(instr), constants.MaxDepositRecipientLen)
	}
	w := newRP7World(t)
	sent := routerWatch(t)
	dc := DepositContractAddress(rp7Vault)
	n, _, nodes := w.mine(1,
		transferLog(rp7USDC, rp7User, rp7Vault, 3_000_000),
		depositLog(dc, rp7User, rp7USDC, big.NewInt(3_000_000), instr))
	if err := mapContract(n, nodes, 1); err != nil {
		t.Fatalf("contract map: %v", err)
	}
	if len(*sent) != 1 {
		t.Fatalf("router called %d times, want once: %v", len(*sent), *sent)
	}
	for _, want := range []string{
		`"recipient":"did:pkh:eip155:1:` + addr + `"`, // checksummed, though sent lower-case
		`"asset_in":"USDC"`, `"asset_out":"eth"`, `"destination_chain":"ETH"`,
	} {
		if !strings.Contains((*sent)[0], want) {
			t.Errorf("router payload %s\n\tmissing %s", (*sent)[0], want)
		}
	}
}

// RP-8 required a floor to be PRESENT. "0" satisfied presence and nothing
// else: the pool checks `if MinAmountOut != nil`, so "0" was forwarded and
// passed trivially, which is exactly the unprotected swap RP-8 refuses. These
// values are now read as no floor at all, so no swap runs and the deposit is
// owed home.
func TestUSDCSWAP1_AFloorlikeValueThatProtectsNothingIsNotAFloor(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"1", true},
		{"900", true},
		{"12345678901234567890", true},
		{strings.Repeat("9", 78), true},  // uint256's width
		{strings.Repeat("9", 79), false}, // past it
		{"0", false},                     // forwarded and passes trivially
		{"00", false},
		{"0900", false}, // leading zero
		{"-1", false},   // negative: the DX-H5 shape
		{"+1", false},
		{"1.5", false},
		{"1e9", false},
		{" 1", false},
		{"abc", false},
		{"", false},
	} {
		got, ok := slippageFloor(tc.in)
		if ok != tc.want || (tc.want && got != tc.in) {
			t.Errorf("slippageFloor(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.in, tc.want)
		}
	}
}

func TestUSDCSWAP1_AZeroFloorIsOwedHomeNotSwapped(t *testing.T) {
	for _, floor := range []string{"0", "-1", "abc"} {
		w := newRP7World(t)
		sent := routerWatch(t)
		dc := DepositContractAddress(rp7Vault)
		n, _, nodes := w.mine(1,
			transferLog(rp7USDC, rp7User, rp7Vault, 3_000_000),
			depositLog(dc, rp7User, rp7USDC, big.NewInt(3_000_000),
				"swap_to=hive:bob&asset_out=hbd&min_amount_out="+floor))
		if err := mapContract(n, nodes, 1); err != nil {
			t.Fatalf("min_amount_out=%s: contract map: %v", floor, err)
		}
		if len(*sent) != 0 {
			t.Errorf("min_amount_out=%s reached the router unprotected: %v", floor, *sent)
		}
		if got := GetBalance(constants.OwedHomeHoldAccount, "USDC"); got.Cmp(big.NewInt(3_000_000)) != 0 {
			t.Errorf("min_amount_out=%s: owed-home holds %s USDC, want 3000000", floor, got)
		}
	}
}
