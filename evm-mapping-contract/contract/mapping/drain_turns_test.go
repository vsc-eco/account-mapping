package mapping

import (
	"encoding/base64"
	"math/big"
	"strconv"
	"testing"

	"evm-mapping-contract/contract/constants"
	"evm-mapping-contract/contract/crypto"
	"evm-mapping-contract/contract/rlp"
	"evm-mapping-contract/sdk"
)

// drainAt drains once with the clock at the given Hive block.
func drainAt(t *testing.T, height uint64) int {
	t.Helper()
	as(t, "hive:anyone", rpNow)
	sdk.SetTestBlockHeight(height)
	return drainWith(1, [20]byte{1}, 8)
}

func queueUSDC(t *testing.T, user string) {
	t.Helper()
	as(t, user, qfStale)
	if _, err := HandleUnmapERC20(&TransferParams{Amount: "1000", To: qfTo, Asset: "USDC", TokenAddress: "0x00000000000000000000000000000000000000c0"}, [20]byte{1}, 1); err != nil {
		t.Fatal(err)
	}
}

// One token withdrawal waits (gas reserve empty) and removed entries follow it:
// the ETH withdrawal behind them goes out within one round of turns, whatever
// their number, and the waiting one stays queued.
func TestDrain_RemovedEntriesDoNotHideTheOnesBehind(t *testing.T) {
	for _, gaps := range []int{0, 62, 63, 64, 500, 3000} {
		rpBridge(t, big.NewInt(0), "hive:t", "hive:eth")
		queueUSDC(t, "hive:t")
		sdk.StateSetObject(constants.WithdrawQueueTailKey, strconv.Itoa(1+gaps))
		qfQueueETH(t, "hive:eth", "")
		parts := uint64(gaps+2+63) / 64
		issued, at := 0, uint64(0)
		for h := uint64(107_000_013); issued == 0 && at <= 2*parts*constants.DrainTurnBlocks; at += 20 { // a drain a minute
			issued = drainAt(t, h+at)
		}
		if issued != 1 {
			t.Fatalf("%d removed entries: the ETH withdrawal behind them is not issued in %d blocks", gaps, at)
		}
		if q := GetQueued(0); q == nil || q.Asset != "USDC" {
			t.Fatalf("%d removed entries: the waiting withdrawal is gone", gaps)
		}
	}
}

// The same with 64 that really wait (a token that is still being swept).
func TestDrain_WaitingEntriesDoNotHideTheOnesBehind(t *testing.T) {
	users := []string{"hive:eth"}
	for i := 0; i < 5; i++ {
		users = append(users, "hive:t"+strconv.Itoa(i))
	}
	rpBridge(t, big.NewInt(0), users...)
	for i := 0; i < 70; i++ {
		queueUSDC(t, users[1+i/16])
	}
	qfQueueETH(t, "hive:eth", "")
	if n := drainAt(t, 107_000_000) + drainAt(t, 107_000_000+constants.DrainTurnBlocks); n != 1 {
		t.Fatalf("issued %d in one round of turns, want the ETH withdrawal", n)
	}
}

// With any number of removed entries behind it, a payable head never waits
// longer than one turn.
func TestDrain_TheHeadHasEverySecondTurn(t *testing.T) {
	for h := uint64(107_000_000); h < 107_000_000+20*constants.DrainTurnBlocks; h += 20 {
		rpBridge(t, big.NewInt(0), "hive:eth")
		qfQueueETH(t, "hive:eth", "")
		sdk.StateSetObject(constants.WithdrawQueueTailKey, "1000")
		if drainAt(t, h)+drainAt(t, h+constants.DrainTurnBlocks) != 1 {
			t.Fatalf("height %d: the head is not issued within one turn", h)
		}
	}
}

// A queue one call can read starts at its head at any time.
func TestDrain_AShortQueueKeepsItsOrder(t *testing.T) {
	for turn := uint64(0); turn < 5; turn++ {
		rpBridge(t, big.NewInt(0), "hive:a", "hive:b")
		for i := 0; i < 10; i++ {
			qfQueueETH(t, "hive:a", "")
		}
		qfQueueETH(t, "hive:b", "")
		if n := drainAt(t, turn*constants.DrainTurnBlocks); n != 8 || GetQueued(7) != nil || GetQueued(8) == nil {
			t.Fatalf("turn %d: issued %d, not the first eight", turn, n)
		}
	}
}

func (w *migWorld) accountWithCode(addr [20]byte, nonce uint64, codeHash []byte) *AccountProof {
	acct := rlp.EncodeList(rlp.EncodeUint64(nonce), rlp.EncodeBigInt(big.NewInt(1)), rlp.EncodeBytes(make([]byte, 32)), rlp.EncodeBytes(codeHash))
	leaf := rlp.EncodeList(rlp.EncodeBytes(append([]byte{0x20}, crypto.Keccak256(addr[:])...)), rlp.EncodeBytes(acct))
	var root [32]byte
	copy(root[:], crypto.Keccak256(leaf))
	w.n++
	w.hdr(w.n, root, [32]byte{}, [32]byte{})
	return &AccountProof{BlockHeight: w.n, Proof: base64.StdEncoding.EncodeToString(leaf)}
}

// A vault address with code halts, also while the bridge's own open
// withdrawals cover its nonce; the owner's clear is final for the same code.
func TestTheft_CodeAtAVaultAddressHalts(t *testing.T) {
	w := newMigWorld(t)
	sdk.StateSetObject(constants.NonceConfirmedKey, "0")
	sdk.StateSetObject(constants.NoncePendingKey, "3") // three of ours are open
	code := crypto.Keccak256([]byte{0xef, 0x01, 0x00, 1, 2, 3})
	report := func(nonce uint64, hash []byte) error {
		_, err := HandleReportUnauthorizedSpend(&ReportUnauthorizedSpendParams{Gen: 1, Proof: w.accountWithCode(w.gen1, nonce, hash)})
		return err
	}
	if err := report(1, crypto.Keccak256(nil)); err == nil || TheftHalted() {
		t.Fatalf("an account without code: err %v, halted %v; want refused", err, TheftHalted())
	}
	if err := report(1, code); err != nil || !TheftHalted() || !ActiveVaultReported() {
		t.Fatalf("an account with code: err %v, halted %v, reported %v; want a halt", err, TheftHalted(), ActiveVaultReported())
	}
	ClearTheftHalt()
	if err := report(2, code); err == nil || TheftHalted() {
		t.Fatalf("the same code after the owner's clear: err %v, halted %v; want refused", err, TheftHalted())
	}
	if err := report(4, code); err != nil || !TheftHalted() {
		t.Fatalf("a nonce above ours after the clear: err %v; want a halt", err)
	}
}

// Decimals of a token somebody holds cannot change; everything else can.
func TestRegister_DecimalsOfAHeldTokenStay(t *testing.T) {
	w := newMigWorld(t) // usdc registered with 6, supply held
	s := GetSupply("usdc")
	if s.Active.Sign() <= 0 {
		s.Active.SetInt64(1)
		SetSupply("usdc", s)
	}
	for _, d := range []uint8{0, 5, 18} {
		if err := RegisterTokenFull(1, w.usdc, "usdc", d, 10_000_000, 0, 0); err == nil {
			t.Fatalf("%d decimals accepted for a held token with 6", d)
		}
	}
	if err := RegisterTokenFull(1, w.usdc, "usdc", 6, 20_000_000, 0, 0); err != nil {
		t.Fatalf("a new minimum refused: %v", err)
	}
	SetSupply("usdc", newSupply())
	if err := RegisterTokenFull(1, w.usdc, "usdc", 8, 10_000_000, 0, 0); err != nil {
		t.Fatalf("decimals of a token nobody holds refused: %v", err)
	}
}
