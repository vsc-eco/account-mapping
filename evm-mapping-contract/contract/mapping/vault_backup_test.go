package mapping

import (
	"encoding/hex"
	"math/big"
	"os"
	"strings"
	"testing"

	"evm-mapping-contract/contract/constants"
	"evm-mapping-contract/contract/crypto"
	"evm-mapping-contract/sdk"
)

// testBackup is the contract for testWallet: "cast create2" with the proxy, salt 0 and
// VaultBackup.creation.hex ++ the wallet.
const (
	testWallet = "0x000000000000000000000000000000000000bac0"
	testBackup = "0xdc6cb9ce7384fd79e6e9a1d4551ad98441e63f26"
)

func codeOf(t *testing.T, addr string) []byte {
	t.Helper()
	a, err := crypto.HexToAddress(addr)
	if err != nil {
		t.Fatal(err)
	}
	return crypto.Keccak256(append([]byte{0xef, 0x01, 0x00}, a[:]...))
}

func wantErr(t *testing.T, what string, err error, part string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), part) {
		t.Fatalf("%s: %v; want an error with %q", what, err, part)
	}
}

// What the key signs is what Ethereum checks: signature made with foundry's
// "cast wallet sign-auth 0x1111.. --nonce 5 --chain 11155111", key 7.
func TestBackup_TheDigestIsEthereums(t *testing.T) {
	a, _ := crypto.HexToAddress("0x1111111111111111111111111111111111111111")
	r, _ := hex.DecodeString("cf82e6886e1028656c2fd67bbc758e3a7aec3d1d90b4786ee57f9e33460a7777")
	s, _ := hex.DecodeString("24c2d6e6421d6d0a15e6ae6f98e19203e26c76c64281519e1eb7dbcc01101d5f")
	got, err := crypto.EcrecoverStrict(backupDigest(11155111, a, 5), 1, r, s)
	if err != nil || !strings.EqualFold(crypto.AddressToHex(got), "0xd41c057fd1c78805AAC12B0A94a405c0461A6FBb") {
		t.Fatalf("recovered %s, %v", crypto.AddressToHex(got), err)
	}
}

// newVaultWorld: gen 1 is in use and has sent 4 withdrawals, gen 2 has its key and waits.
func newVaultWorld(t *testing.T) *migWorld {
	t.Helper()
	w := newMigWorld(t)
	SetPendingNonce(4)
	SetConfirmedNonce(4)
	for _, a := range vaultAssets() {
		setVaultBook(0, a, new(big.Int))
	}
	if _, _, err := MintNextGeneration(uint32(w.n)); err != nil {
		t.Fatal(err)
	}
	sdk.StubSetTssKeyFor("primaryv2", "active,"+testPub3+",ecdsa,1,1")
	return w
}

func addr2(t *testing.T) [20]byte {
	t.Helper()
	a, ok := genKeyAddress(2)
	if !ok {
		t.Fatal("the new vault has no address")
	}
	return a
}

// confirm proves the new vault's number and code.
func confirm(w *migWorld, t *testing.T, used uint64, code []byte) (string, error) {
	t.Helper()
	return HandleConfirmBackup(w.accountWithCode(addr2(t), used, code))
}

// The bridge names VaultBackup.sol with the owner's wallet, as built in l1-deposit.
func TestBackup_TheContractIsVaultBackup(t *testing.T) {
	newMigWorld(t)
	built, err := os.ReadFile("../../../l1-deposit/VaultBackup.creation.hex")
	if err != nil || strings.TrimPrefix(strings.TrimSpace(string(built)), "0x") != constants.VaultBackupCreationCode {
		t.Fatalf("the creation code is not l1-deposit's (%v)", err)
	}
	if err := SetVaultBackup(testWallet); err != nil {
		t.Fatal(err)
	}
	if got := stateText(constants.VaultBackupKey); got != testBackup {
		t.Fatalf("contract %s, want %s", got, testBackup)
	}
}

func TestBackup_TheNewVaultHasItBeforeItIsUsed(t *testing.T) {
	newMigWorld(t)
	_, err := HandleAttachBackup(1)
	wantErr(t, "no new vault", err, "no new vault is waiting")
	wantErr(t, "not an address", SetVaultBackup("0x12"), "wallet must be")
	wantErr(t, "a misspelled field", SetVaultBackup(""), "wallet must be")
	wantErr(t, "the zero address", SetVaultBackup("0x0000000000000000000000000000000000000000"), "wallet must be")
	w := newVaultWorld(t)
	_, err = HandleAttachBackup(1)
	wantErr(t, "nothing set", err, "no backup wallet")
	if err := SetVaultBackup(testWallet); err != nil {
		t.Fatal(err)
	}
	none := crypto.Keccak256(nil)
	activate := func() error { _, _, _, err := ActivatePendingGeneration(uint32(w.n)); return err }
	_, err = confirm(w, t, 1, codeOf(t, testBackup))
	wantErr(t, "never asked for", err, "attachBackup first")
	wantErr(t, "without its backup", activate(), "its backup is not on Ethereum yet")
	a, _ := crypto.HexToAddress(testBackup)
	want := "primaryv2," + hex.EncodeToString(backupDigest(1, a, 0))
	for i := range 2 { // asked again: the same signature
		if _, err := HandleAttachBackup(1); err != nil || sdk.TestSignRequests()[i] != want {
			t.Fatalf("%v, asked to sign %v, want %s", err, sdk.TestSignRequests(), want)
		}
	}
	_, err = confirm(w, t, 0, none)
	wantErr(t, "not on Ethereum yet", err, "not on Ethereum yet")
	_, err = confirm(w, t, 1, none)
	wantErr(t, "number 0 used for something else", err, "signed something else")
	_, err = confirm(w, t, 1, codeOf(t, "0x3333333333333333333333333333333333333333"))
	wantErr(t, "another contract's code", err, "signed something else")
	_, err = confirm(w, t, 2, codeOf(t, testBackup))
	wantErr(t, "a number more", err, "signed something else")
	wantErr(t, "asked for and not there", activate(), "its backup is not on Ethereum yet")
	if out, err := confirm(w, t, 1, codeOf(t, testBackup)); err != nil || out != "attached" {
		t.Fatalf("confirm: %q, %v", out, err)
	}
	if out, err := HandleAttachBackup(1); err != nil || out != "attached" {
		t.Fatalf("attached already: %q, %v", out, err)
	}
	// The wallet named last counts: a vault with an older one is not put into use.
	if err := SetVaultBackup("0x2222222222222222222222222222222222222222"); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "another wallet named", activate(), "another backup wallet than the one named now")
	ClearVaultBackup()
	wantErr(t, "cleared", activate(), "another backup wallet than the one named now")
	if err := SetVaultBackup(testWallet); err != nil {
		t.Fatal(err)
	}
	if GetPendingNonce() != 4 || GetConfirmedNonce() != 4 || TheftHalted() {
		t.Fatalf("the vault in use noticed: %d/%d, halted %v", GetPendingNonce(), GetConfirmedNonce(), TheftHalted())
	}
	if err := activate(); err != nil {
		t.Fatal(err)
	}
	if GetPendingNonce() != 1 || GetConfirmedNonce() != 1 || InFlightWithdrawals() != 0 || SweepNonce(1) != 4 {
		t.Fatalf("numbers %d/%d, old vault's sweep %d; want 1/1 and 4", GetPendingNonce(), GetConfirmedNonce(), SweepNonce(1))
	}
}

// Without a backup contract everything is as before: number 0 is the first withdrawal's.
func TestBackup_NoneSet(t *testing.T) {
	w := newVaultWorld(t)
	if _, _, _, err := ActivatePendingGeneration(uint32(w.n)); err != nil {
		t.Fatal(err)
	}
	if GetPendingNonce() != 0 || GetConfirmedNonce() != 0 {
		t.Fatalf("numbers %d/%d, want 0/0", GetPendingNonce(), GetConfirmedNonce())
	}
	_, err := HandleAttachBackup(1)
	wantErr(t, "a vault in use", err, "no new vault is waiting")
}

// A bridge's first vault is put into use without one, also with a wallet named.
func TestBackup_TheFirstVaultGetsNone(t *testing.T) {
	w := newMigWorld(t)
	sdk.StateDeleteObject(constants.VaultRegistryKey)
	vaultStateMemo = nil
	sdk.StubSetTssKeyFor("primary", "active,"+testPub3+",ecdsa,1,1")
	if err := SetVaultBackup(testWallet); err != nil {
		t.Fatal(err)
	}
	gen, _, err := MintNextGeneration(uint32(w.n))
	if err == nil || gen != 0 { // the key is there: it comes in as the pending first one
		t.Fatalf("generation %d, %v", gen, err)
	}
	_, err = HandleAttachBackup(1)
	wantErr(t, "the first vault", err, "first vault gets no backup")
	if _, _, _, err := ActivatePendingGeneration(uint32(w.n)); err != nil || GetPendingNonce() != 0 {
		t.Fatalf("%v, next number %d", err, GetPendingNonce())
	}
}

// A key change that cannot wait: the owner clears it, and another new key goes without.
func TestBackup_TheOwnerCanGoWithout(t *testing.T) {
	w := newVaultWorld(t)
	if err := SetVaultBackup(testWallet); err != nil {
		t.Fatal(err)
	}
	if _, err := HandleAttachBackup(1); err != nil {
		t.Fatal(err)
	}
	ClearVaultBackup()
	if _, err := DiscardPendingGeneration(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := MintNextGeneration(uint32(w.n)); err != nil {
		t.Fatal(err)
	}
	sdk.StubSetTssKeyFor("primaryv3", "active,"+testPub3+",ecdsa,1,1")
	if _, _, _, err := ActivatePendingGeneration(uint32(w.n)); err != nil || GetPendingNonce() != 0 {
		t.Fatalf("%v, next number %d", err, GetPendingNonce())
	}
}

// The old vault's withdrawals still settle after the change: the numbers of the new one
// start at 1 once they have, and the theft check knows the backup all the time.
func TestBackup_NumbersAfterTheOldVaultsWithdrawals(t *testing.T) {
	w := newVaultWorld(t)
	if err := SetVaultBackup(testWallet); err != nil {
		t.Fatal(err)
	}
	if _, err := HandleAttachBackup(1); err != nil {
		t.Fatal(err)
	}
	if _, err := confirm(w, t, 1, codeOf(t, testBackup)); err != nil {
		t.Fatal(err)
	}
	StorePendingSpend(PendingSpend{Nonce: 4, Asset: "eth", Amount: big.NewInt(1), VaultAtQueue: crypto.AddressToHex(w.gen1)})
	SetPendingNonce(5)
	if _, _, _, err := ActivatePendingGeneration(uint32(w.n)); err != nil {
		t.Fatal(err)
	}
	vault := addr2(t)
	report := func(nonce uint64, code []byte) error {
		_, err := HandleReportUnauthorizedSpend(&ReportUnauthorizedSpendParams{Gen: 2, Proof: w.accountWithCode(vault, nonce, code)})
		return err
	}
	if !withdrawalNoncesHeld() || GetPendingNonce() != 5 {
		t.Fatalf("the old vault still has one open: held %v, next %d", withdrawalNoncesHeld(), GetPendingNonce())
	}
	wantErr(t, "while the old one settles", report(1, codeOf(t, testBackup)), "no unauthorized spend")
	DeletePendingSpend(4)
	SetConfirmedNonce(5)
	if withdrawalNoncesHeld() || GetPendingNonce() != 1 || GetConfirmedNonce() != 1 {
		t.Fatalf("handed over: numbers %d/%d, want 1/1", GetPendingNonce(), GetConfirmedNonce())
	}
	wantErr(t, "in use", report(1, codeOf(t, testBackup)), "no unauthorized spend")
	if TheftHalted() {
		t.Fatal("our own backup stopped the bridge")
	}
	if rollGas(&PendingSpend{VaultAtQueue: crypto.AddressToHex(vault)}) != constants.MinETHSweepGas ||
		rollGas(&PendingSpend{VaultAtQueue: crypto.AddressToHex(w.gen1)}) != constants.ETHTransferGas {
		t.Fatal("a roll needs more gas only where the code is")
	}
	if err := report(1, codeOf(t, "0x3333333333333333333333333333333333333333")); err != nil || !TheftHalted() {
		t.Fatalf("another contract's code: %v, halted %v; want the halt", err, TheftHalted())
	}
	sdk.StateDeleteObject(constants.TheftHaltKey)
	if err := report(2, codeOf(t, testBackup)); err != nil || !TheftHalted() {
		t.Fatalf("a transaction nobody asked for: %v, halted %v; want the halt", err, TheftHalted())
	}
}

// The move into a vault that carries the backup has the gas it takes there, also on a
// bridge whose owner never set a default limit.
func TestBackup_TheMoveIntoTheNewVaultHasTheGas(t *testing.T) {
	w := newMigWorld(t)
	sdk.StateDeleteObject(constants.ETHGasLimitKey)
	if _, err := HandleMigrateVault(1, w.accountProof(w.gen0, 0, VaultBook(0, "eth"))); err != nil {
		t.Fatal(err)
	}
	if r := GetSweep(0, 0); r == nil || r.Gas < constants.MinETHSweepGas {
		t.Fatalf("sweep %+v: want at least %d gas", r, constants.MinETHSweepGas)
	}
}
