package mapping

import (
	"math/big"
	"strings"
	"testing"

	"evm-mapping-contract/contract/constants"
	"evm-mapping-contract/contract/crypto"
)

// AFFILIATE-HBD-1 (owner 12-18): a swap from Ethereum carries the interface's
// fee (beneficiary / ref_bps, short b / r) to the router, which takes it once
// at the swap's HBD point. MagiDepositV2 takes a 256-byte recipient, so the
// fee fits for every receiver; MagiDeposit (128) stays accepted.

const (
	// 168 bytes: a Bitcoin taproot receiver on Magi, the minimum and the fee.
	affLong = "s=did:pkh:bip122:000000000019d6689c085ae165831e93:bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr&a=starpro&c=MAGI&m=1234567890123&b=hive:altera.app&r=25"
	affFee  = `"beneficiary":"hive:altera.app","ref_bps":25`
)

func affMap(t *testing.T, dc [20]byte, recipient string) (*[]string, error) {
	t.Helper()
	w := newRP7World(t)
	sent := routerWatch(t)
	n, _, nodes := w.mine(1,
		transferLog(rp7USDC, rp7User, rp7Vault, 3_000_000),
		depositLog(dc, rp7User, rp7USDC, big.NewInt(3_000_000), recipient))
	return sent, mapContract(n, nodes, 1)
}

func TestAFFHBD1_TheFeeReachesTheRouter(t *testing.T) {
	for _, instr := range []string{
		"s=hive:bob&a=hbd&m=1&c=MAGI&b=hive:altera.app&r=25",
		"swap_to=hive:bob&asset_out=hbd&min_amount_out=1&destination_chain=MAGI&beneficiary=hive:altera.app&ref_bps=25",
	} {
		sent, err := affMap(t, DepositContractAddress(rp7Vault), instr)
		if err != nil {
			t.Fatalf("%q: map: %v", instr, err)
		}
		if len(*sent) != 1 || !strings.Contains((*sent)[0], affFee) {
			t.Fatalf("%q: router payload %v, want %s", instr, *sent, affFee)
		}
	}
	// No fee keys: no fee fields at all (omitempty), as before.
	sent, err := affMap(t, DepositContractAddress(rp7Vault), "s=hive:bob&a=hbd&m=1&c=MAGI")
	if err != nil || len(*sent) != 1 || strings.Contains((*sent)[0], "ref_bps") || strings.Contains((*sent)[0], "beneficiary") {
		t.Fatalf("no fee asked: %v %v", *sent, err)
	}
	// An empty ref_bps is no fee, as an empty value of any key is nothing
	// (THORChain reads empty affiliate bps as 0).
	sent, err = affMap(t, DepositContractAddress(rp7Vault), "s=hive:bob&a=hbd&m=1&c=MAGI&b=hive:altera.app&r=")
	if err != nil || len(*sent) != 1 || strings.Contains((*sent)[0], "ref_bps") {
		t.Fatalf("empty ref_bps: %v %v", *sent, err)
	}
	// A bare 0x beneficiary is its DID, like swap_to.
	sent, err = affMap(t, DepositContractAddress(rp7Vault), "s=hive:bob&a=hbd&m=1&c=MAGI&b=0x742d35cc6634c0532925a3b844bc454e4438f44e&r=25")
	if err != nil || len(*sent) != 1 || !strings.Contains((*sent)[0], `"beneficiary":"did:pkh:eip155:1:0x742d35Cc6634C0532925a3b844Bc454e4438f44e"`) {
		t.Fatalf("bare 0x beneficiary: %v %v", *sent, err)
	}
}

// A fee the bridge cannot read leaves the swap unrun: the deposit is owed home
// whole (THORChain refunds a memo whose affiliate is bad). The router refuses
// the rest (above 1,000 bps, no beneficiary), which also owes it home.
func TestAFFHBD1_AnUnreadableFeeIsOwedHome(t *testing.T) {
	for _, bad := range []string{"&r=abc", "&r=-5", "&r=70000", "&b=not an address&r=25", "&b=bob-hive:mallory&r=25"} {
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

// MagiDepositV2 takes the long instruction; MagiDeposit still refuses it at its
// 128 bytes (its own L1 bound would have reverted it anyway), and V2 refuses
// past 256.
func TestAFFHBD1_V2TakesALongInstruction(t *testing.T) {
	if len(affLong) != 168 {
		t.Fatalf("test instruction is %d bytes", len(affLong))
	}
	sent, err := affMap(t, DepositContractAddressV2(rp7Vault), affLong)
	if err != nil {
		t.Fatalf("v2 map: %v", err)
	}
	if len(*sent) != 1 {
		t.Fatalf("router called %d times: %v", len(*sent), *sent)
	}
	for _, want := range []string{affFee, `"asset_out":"starpro"`, `"min_amount_out":"1234567890123"`,
		`"recipient":"did:pkh:bip122:000000000019d6689c085ae165831e93:bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"`} {
		if !strings.Contains((*sent)[0], want) {
			t.Errorf("router payload %s\n\tmissing %s", (*sent)[0], want)
		}
	}
	if _, err := affMap(t, DepositContractAddress(rp7Vault), affLong); err == nil || !strings.Contains(err.Error(), "not a Deposit log") {
		t.Fatalf("v1 took %d bytes: %v", len(affLong), err)
	}
	if _, err := affMap(t, DepositContractAddressV2(rp7Vault), strings.Repeat("x", 257)); err == nil || !strings.Contains(err.Error(), "not a Deposit log") {
		t.Fatalf("v2 took 257 bytes: %v", err)
	}
	// 256 bytes parse (an unusable instruction, so it is owed home, not refused).
	if _, err := affMap(t, DepositContractAddressV2(rp7Vault), strings.Repeat("x", 256)); err != nil {
		t.Fatalf("v2 refused 256 bytes: %v", err)
	}
	// Another vault's V2 is not this bridge's.
	if _, err := affMap(t, DepositContractAddressV2([20]byte{0: 0x42}), "s=hive:bob&a=hbd&m=1&c=MAGI"); err == nil {
		t.Fatal("credited a Deposit log from another vault's MagiDepositV2")
	}
	// V1 is unchanged.
	sent, err = affMap(t, DepositContractAddress(rp7Vault), "s=hive:bob&a=hbd&m=1&c=MAGI&b=hive:altera.app&r=25")
	if err != nil || len(*sent) != 1 {
		t.Fatalf("v1 short swap: %v %v", *sent, err)
	}
}

// The two versions have their own addresses, and a token withdrawal to either
// is refused (the tokens would go straight back to the vault).
func TestAFFHBD1_V2HasItsOwnAddressAndIsNoWithdrawalTarget(t *testing.T) {
	w := newMigWorld(t)
	v1, v2 := DepositContractAddress(w.gen1), DepositContractAddressV2(w.gen1)
	if v1 == v2 {
		t.Fatal("v1 and v2 derive the same address")
	}
	for _, dc := range [][20]byte{v1, v2, DepositContractAddressV2(w.gen0)} {
		if err := refuseVaultDestination(dc, w.gen1, true); err == nil || !strings.Contains(err.Error(), "deposit contract") {
			t.Fatalf("token withdrawal to %x: %v, want the deposit-contract refusal", dc, err)
		}
	}
	if got := depositContractMaxRecipient([20]byte{0: 9}, w.gen1); got != 0 {
		t.Fatalf("an unrelated address has bound %d", got)
	}
}

// depositAddressV2 names MagiDepositV2 only once its own code is proven;
// attesting MagiDeposit does not attest it, nor the reverse.
func TestAFFHBD1_V2IsAttestedApart(t *testing.T) {
	w := newMigWorld(t)
	v1, v2 := DepositContractAddress(w.gen1), DepositContractAddressV2(w.gen1)

	p := w.codeProof(v1, someCodeHash)
	p.Gen = 1
	if _, err := HandleAttestDepositContract(p); err != nil {
		t.Fatalf("attest v1: %v", err)
	}
	if _, ok := ActiveDepositAddressV2(); ok {
		t.Fatal("v1's attestation named v2")
	}
	// A proof of v1's code does not attest v2.
	p.Version = 2
	if _, err := HandleAttestDepositContract(p); err == nil {
		t.Fatal("attested v2 with a proof of v1's address")
	}
	p = w.codeProof(v2, someCodeHash)
	p.Gen, p.Version = 1, 3
	if _, err := HandleAttestDepositContract(p); err == nil || !strings.Contains(err.Error(), "version must be 1 or 2") {
		t.Fatalf("version 3: %v", err)
	}
	p.Version = 2
	out, err := HandleAttestDepositContract(p)
	if err != nil || !strings.Contains(out, "attested MagiDepositV2") {
		t.Fatalf("attest v2: %q %v", out, err)
	}
	if got, ok := ActiveDepositAddressV2(); !ok || got != v2 {
		t.Fatalf("depositAddressV2: %x %v, want %x", got, ok, v2)
	}
	if got, ok := ActiveDepositAddress(); !ok || got != v1 {
		t.Fatalf("depositAddress changed: %x %v, want v1 %x", got, ok, v1)
	}
	if out, err := HandleAttestDepositContract(p); err != nil || !strings.Contains(out, "already attested") {
		t.Fatalf("second v2 attestation: %q %v", out, err)
	}
}
