package mapping

import (
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"strconv"
	"strings"
	"testing"

	"evm-mapping-contract/contract/blocklist"
	"evm-mapping-contract/contract/constants"
	"evm-mapping-contract/contract/crypto"
	"evm-mapping-contract/contract/rlp"
	"evm-mapping-contract/sdk"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// DEPOSIT-LOG-1: every credited deposit writes one
// "map|t=<to>|f=<0x sender>|a=<amount>|as=<asset>|bn=<L1 block>|ti=<tx index>"
// line (the BTC bridge's "map|t=|f=|a=" plus asset and place), so an indexer
// can list a deposit under the account it was credited to.

// The deposit lines written since the log had `mark` entries (resetting the
// test state would also drop the world's headers and registry).
func depositLogs(mark int) []string {
	var out []string
	logs := sdk.TestLogs()
	if mark > len(logs) {
		mark = len(logs)
	}
	for _, l := range logs[mark:] {
		if strings.HasPrefix(l, "map|") {
			out = append(out, l)
		}
	}
	return out
}

func wantOneDepositLog(t *testing.T, mark int, want string) {
	t.Helper()
	got := depositLogs(mark)
	if len(got) != 1 || got[0] != want {
		t.Fatalf("deposit log lines %q, want exactly [%q]", got, want)
	}
}

// A plain ETH transfer to the vault; calldata may carry instructions.
func mineETHTransfer(t *testing.T, w *rp7World, value *big.Int, data []byte) VerificationRequest {
	t.Helper()
	raw := mapceiTx(t, value, data)
	txRoot, txNodes := buildSingleLeafMPT(raw)
	receipt := append([]byte{0x02}, rlp.EncodeList(rlp.EncodeUint64(1), rlp.EncodeUint64(21_000),
		rlp.EncodeBytes(make([]byte, 256)), rlp.EncodeList())...)
	rcRoot, rcNodes := buildSingleLeafMPT(receipt)
	w.n++
	w.headers[w.n] = (&blocklist.EthBlockHeader{BlockNumber: w.n, TransactionsRoot: txRoot, ReceiptsRoot: rcRoot,
		BaseFeePerGas: 1e9, GasLimit: 30_000_000, ChainId: 11155111}).Serialize()
	return VerificationRequest{BlockHeight: w.n, TxIndex: 1, DepositType: "eth",
		RawHex: hex.EncodeToString(raw), MerkleProofHex: hex.EncodeToString(concatBytes(txNodes)),
		ReceiptProof: base64.StdEncoding.EncodeToString(concatBytes(rcNodes))}
}

func mapceiSender(t *testing.T) [20]byte {
	t.Helper()
	priv := secp256k1.PrivKeyFromBytes(bytesOf(t, "4646464646464646464646464646464646464646464646464646464646464646"))
	sender, err := crypto.PubkeyAddress(priv.PubKey().SerializeUncompressed())
	if err != nil {
		t.Fatal(err)
	}
	return sender
}

func TestDEPOSITLOG1_PlainETHToItsSender(t *testing.T) {
	w := newRP7World(t)
	mark := len(sdk.TestLogs())
	req := mineETHTransfer(t, w, big.NewInt(1e18), nil)
	if err := HandleMap(&MapParams{TxData: req}, rp7Vault, 11155111); err != nil {
		t.Fatal(err)
	}
	s := mapceiSender(t)
	wantOneDepositLog(t, mark, "map|t="+crypto.AddressToDID(s)+"|f="+crypto.AddressToHex(s)+
		"|a=1000000000000000000|as=eth|bn="+strconv.FormatUint(req.BlockHeight, 10)+"|ti=1")
}

func TestDEPOSITLOG1_PlainETHToADepositToInstruction(t *testing.T) {
	w := newRP7World(t)
	mark := len(sdk.TestLogs())
	req := mineETHTransfer(t, w, big.NewInt(2e16), []byte("deposit_to=hive:bob"))
	if err := HandleMap(&MapParams{TxData: req}, rp7Vault, 11155111); err != nil {
		t.Fatal(err)
	}
	if GetBalance("hive:bob", "eth").Cmp(big.NewInt(2e16)) != 0 {
		t.Fatal("hive:bob was not credited")
	}
	wantOneDepositLog(t, mark, "map|t=hive:bob|f="+crypto.AddressToHex(mapceiSender(t))+
		"|a=20000000000000000|as=eth|bn="+strconv.FormatUint(req.BlockHeight, 10)+"|ti=1")
}

func TestDEPOSITLOG1_MagiDepositETHAndToken(t *testing.T) {
	w := newRP7World(t)
	dc := DepositContractAddress(rp7Vault)
	mark := len(sdk.TestLogs())
	n, _, nodes := w.mine(1, depositLog(dc, rp7User, [20]byte{}, big.NewInt(1e18), "hive:bob"))
	if err := mapContract(n, nodes, 0); err != nil {
		t.Fatal(err)
	}
	wantOneDepositLog(t, mark, "map|t=hive:bob|f="+crypto.AddressToHex(rp7User)+
		"|a=1000000000000000000|as=eth|bn="+strconv.FormatUint(n, 10)+"|ti=1")

	mark = len(sdk.TestLogs())
	n, _, nodes = w.mine(1, transferLog(rp7USDC, rp7User, rp7Vault, 3_000_000),
		depositLog(dc, rp7User, rp7USDC, big.NewInt(3_000_000), "hive:bob"))
	if err := mapContract(n, nodes, 1); err != nil {
		t.Fatal(err)
	}
	// The asset is written lower-case whatever the registry's symbol case.
	wantOneDepositLog(t, mark, "map|t=hive:bob|f="+crypto.AddressToHex(rp7User)+
		"|a=3000000|as=usdc|bn="+strconv.FormatUint(n, 10)+"|ti=1")
}

func TestDEPOSITLOG1_PlainERC20ToItsSender(t *testing.T) {
	w := newRP7World(t)
	wallet := [20]byte{0: 0x5a, 19: 0xfe}
	mark := len(sdk.TestLogs())
	n, receipt, nodes := w.mine(1, transferLog(rp7USDC, wallet, rp7Vault, 5_000_000))
	if err := mapERC20(n, receipt, nodes, 0); err != nil {
		t.Fatal(err)
	}
	wantOneDepositLog(t, mark, "map|t="+crypto.AddressToDID(wallet)+"|f="+crypto.AddressToHex(wallet)+
		"|a=5000000|as=usdc|bn="+strconv.FormatUint(n, 10)+"|ti=1")
}

func TestDEPOSITLOG1_NoLineWhenNothingIsCredited(t *testing.T) {
	// A gas-reserve top-up credits nobody.
	w := newRP7World(t)
	mark := len(sdk.TestLogs())
	req := mineETHTransfer(t, w, big.NewInt(5e16), []byte("to_reserve=1"))
	if err := HandleMap(&MapParams{TxData: req}, rp7Vault, 11155111); err != nil {
		t.Fatal(err)
	}
	if got := depositLogs(mark); len(got) != 0 {
		t.Fatalf("a reserve top-up wrote %q", got)
	}
	// A refused (repeat) map writes nothing either.
	dc := DepositContractAddress(rp7Vault)
	n, _, nodes := w.mine(1, depositLog(dc, rp7User, [20]byte{}, big.NewInt(1e18), "hive:bob"))
	if err := mapContract(n, nodes, 0); err != nil {
		t.Fatal(err)
	}
	mark = len(sdk.TestLogs())
	if err := mapContract(n, nodes, 0); err == nil {
		t.Fatal("a repeat map was accepted")
	}
	if got := depositLogs(mark); len(got) != 0 {
		t.Fatalf("a refused repeat map wrote %q", got)
	}
}

// The line names the identity as the balance is keyed (CanonicalIdentity):
// a lower-case did:pkh:eip155 recipient is credited, and so listed, under
// its checksummed form.
func TestDEPOSITLOG1_LogsTheCanonicalIdentity(t *testing.T) {
	w := newRP7World(t)
	dc := DepositContractAddress(rp7Vault)
	lower := "did:pkh:eip155:1:0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"
	checksummed := "did:pkh:eip155:1:0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
	mark := len(sdk.TestLogs())
	n, _, nodes := w.mine(1, depositLog(dc, rp7User, [20]byte{}, big.NewInt(1e18), lower))
	if err := mapContract(n, nodes, 0); err != nil {
		t.Fatal(err)
	}
	if GetBalance(checksummed, "eth").Cmp(big.NewInt(1e18)) != 0 {
		t.Fatal("the checksummed identity was not credited")
	}
	wantOneDepositLog(t, mark, "map|t="+checksummed+"|f="+crypto.AddressToHex(rp7User)+
		"|a=1000000000000000000|as=eth|bn="+strconv.FormatUint(n, 10)+"|ti=1")
}

func TestDEPOSITLOG1_AFieldCannotBreakTheLine(t *testing.T) {
	if got := logField("system:x|f=0xevil|a=999\nmap|t=y"); strings.ContainsAny(got, "|\n\r") {
		t.Fatalf("logField left a delimiter: %q", got)
	}
}

// DEPOSIT-LOG-2: a deposit the router swapped away writes a line too, marked
// `|sw=1`. It used to write nothing — "the router's swap records it" — but the
// router's event says nothing about an Ethereum deposit, and the only place the
// recipient appears is a ledger entry on a transaction the bridge operator
// signed. A user who bridged ETH straight into HBD could not find the deposit
// by recipient at all. Confirmed on mainnet: the map at Magi block 112370740
// (L1 block 26591891) emitted an EMPTY log set.

func TestDEPOSITLOG2_NativeETHSwapWritesTheDepositSide(t *testing.T) {
	w := newRP7World(t)
	routerWatch(t)
	mark := len(sdk.TestLogs())
	// The shape the owner's mainnet transaction used.
	req := mineETHTransfer(t, w, big.NewInt(11e14),
		[]byte("swap_to=hive:tibfox&asset_out=hbd&min_amount_out=2053&destination_chain=MAGI"))
	if err := HandleMap(&MapParams{TxData: req}, rp7Vault, 11155111); err != nil {
		t.Fatal(err)
	}
	// `t` is who the swap paid, `a`/`as` are what was paid IN on Ethereum.
	wantOneDepositLog(t, mark, "map|t=hive:tibfox|f="+crypto.AddressToHex(mapceiSender(t))+
		"|a=1100000000000000|as=eth|bn="+strconv.FormatUint(req.BlockHeight, 10)+"|ti=1|sw=1")
	// And nothing was credited in the deposited asset — that is what sw=1 says.
	if GetBalance("hive:tibfox", "eth").Sign() != 0 {
		t.Fatal("a swapped deposit must not also credit the input asset")
	}
}

func TestDEPOSITLOG2_MagiDepositTokenSwapWritesTheDepositSide(t *testing.T) {
	w := newRP7World(t)
	routerWatch(t)
	dc := DepositContractAddress(rp7Vault)
	mark := len(sdk.TestLogs())
	n, _, nodes := w.mine(1,
		transferLog(rp7USDC, rp7User, rp7Vault, 3_000_000),
		depositLog(dc, rp7User, rp7USDC, big.NewInt(3_000_000),
			"swap_to=hive:bob&asset_out=hbd&min_amount_out=1&destination_chain=MAGI"))
	if err := mapContract(n, nodes, 1); err != nil {
		t.Fatal(err)
	}
	wantOneDepositLog(t, mark, "map|t=hive:bob|f="+crypto.AddressToHex(rp7User)+
		"|a=3000000|as=usdc|bn="+strconv.FormatUint(n, 10)+"|ti=1|sw=1")
}

func TestDEPOSITLOG2_SwapThatDidNotRunIsNotMarkedSwapped(t *testing.T) {
	// The router refuses, so the deposit stays in its own asset and is owed
	// home to the depositor. That IS a credit of `as`, so no sw=1 — and the
	// recipient is the depositor, not the swap_to that never happened.
	w := newRP7World(t)
	sdk.StateSetObject(constants.RouterContractIdKey, "vsc1router")
	sdk.StubSetContractCallResponder(func(contractId, method, payload string) *string {
		refused := `{"ok":false,"result":"reverted: slippage tolerance exceeded"}`
		return &refused
	})
	defer sdk.StubSetContractCallResponder(nil)

	mark := len(sdk.TestLogs())
	req := mineETHTransfer(t, w, big.NewInt(11e14),
		[]byte("swap_to=hive:tibfox&asset_out=hbd&min_amount_out=999999999&destination_chain=MAGI"))
	if err := HandleMap(&MapParams{TxData: req}, rp7Vault, 11155111); err != nil {
		t.Fatal(err)
	}
	s := mapceiSender(t)
	wantOneDepositLog(t, mark, "map|t="+crypto.AddressToDID(s)+"|f="+crypto.AddressToHex(s)+
		"|a=1100000000000000|as=eth|bn="+strconv.FormatUint(req.BlockHeight, 10)+"|ti=1")
}

// The log reads the recipient back through swapRecipient, so the two must not
// disagree about what counts as a usable swap_to.
func TestDEPOSITLOG2_SwapRecipientMatchesWhatRouteDepositUses(t *testing.T) {
	cases := []struct {
		instr []string
		want  string
	}{
		{nil, ""},
		{[]string{"deposit_to=hive:bob"}, ""},
		{[]string{"swap_to=hive:bob", "asset_out=hbd"}, "hive:bob"},
		// ALLOW-1: a mixed-case hive name is not a usable identity.
		{[]string{"swap_to=hive:Alice"}, ""},
		// A bare 0x is accepted, re-derived to its checksummed DID.
		{[]string{"swap_to=0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"},
			"did:pkh:eip155:1:0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"},
		{[]string{"swap_to="}, ""},
		{[]string{"swap_to=not an identity"}, ""},
	}
	for _, c := range cases {
		if got := swapRecipient(c.instr); got != c.want {
			t.Errorf("swapRecipient(%q) = %q, want %q", c.instr, got, c.want)
		}
	}
}

func TestDEPOSITLOG2_TheMarkerIsAppendedNotInserted(t *testing.T) {
	// Every existing consumer reads the first six fields by position; the
	// marker must never shift them.
	var from [20]byte
	mark := len(sdk.TestLogs())
	logDepositCredit("hive:bob", from, big.NewInt(7), "eth", 42, 9, true)
	got := depositLogs(mark)
	if len(got) != 1 {
		t.Fatalf("want one line, got %q", got)
	}
	parts := strings.Split(got[0], "|")
	if len(parts) != 8 {
		t.Fatalf("want 8 parts, got %d in %q", len(parts), got[0])
	}
	if parts[7] != "sw=1" {
		t.Errorf("marker must be last, got %q", parts[7])
	}
	plain := "map|t=hive:bob|f=" + crypto.AddressToHex(from) + "|a=7|as=eth|bn=42|ti=9"
	if strings.Join(parts[:7], "|") != plain {
		t.Errorf("the first six fields moved:\n got %q\nwant %q", strings.Join(parts[:7], "|"), plain)
	}
}
