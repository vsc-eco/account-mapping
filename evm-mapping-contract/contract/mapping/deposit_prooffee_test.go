package mapping

import (
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"evm-mapping-contract/contract/blocklist"
	"evm-mapping-contract/contract/constants"
	"evm-mapping-contract/contract/crypto"
	"evm-mapping-contract/contract/rlp"
	"evm-mapping-contract/sdk"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// DEPOSIT-PROOFFEE-1 (owner 12-27: "proof payment on all actions that need
// proofs"): a deposit needs a proof like a withdrawal, so every deposit path
// pays the proving fee out of what it credits, to ProofFeeRecipient. Supply
// keeps the gross amount (the fee is an ordinary Magi balance). A to_reserve
// top-up pays nothing. The MagiDeposit and ERC-20 paths are in
// prooffee_test.go; this is the plain ETH transfer to the vault (handlers.go).

// mapVaultETH maps a signed ETH transfer of value with calldata to the vault.
func mapVaultETH(t *testing.T, w *rp7World, value *big.Int, data []byte) error {
	t.Helper()
	raw := mapceiTx(t, value, data)
	txRoot, txNodes := buildSingleLeafMPT(raw)
	receipt := append([]byte{0x02}, rlp.EncodeList(rlp.EncodeUint64(1), rlp.EncodeUint64(21_000),
		rlp.EncodeBytes(make([]byte, 256)), rlp.EncodeList())...)
	rcRoot, rcNodes := buildSingleLeafMPT(receipt)
	w.n++
	w.headers[w.n] = (&blocklist.EthBlockHeader{BlockNumber: w.n, TransactionsRoot: txRoot, ReceiptsRoot: rcRoot,
		BaseFeePerGas: 1e9, GasLimit: 30_000_000, ChainId: 11155111}).Serialize()
	req := VerificationRequest{BlockHeight: w.n, TxIndex: 1, DepositType: "eth",
		RawHex: hex.EncodeToString(raw), MerkleProofHex: hex.EncodeToString(concatBytes(txNodes)),
		ReceiptProof: base64.StdEncoding.EncodeToString(concatBytes(rcNodes))}
	return HandleMap(&MapParams{TxData: req}, rp7Vault, 11155111)
}

// EXPLICIT-1 (owner 12-02): a plain ETH transfer carries no instruction, so it
// is credited to nobody: it is held and owed home, less the proving fee its
// deposit proof cost, and the keeper sends it back to the address.
func TestDEPOSITPROOFFEE1_PlainETHDepositIsOwedHomeLessTheFee(t *testing.T) {
	w := newRP7World(t)
	SetProofFee("eth", big.NewInt(1e14))
	if err := mapVaultETH(t, w, big.NewInt(1e18), nil); err != nil {
		t.Fatalf("the deposit: %v", err)
	}
	priv := secp256k1.PrivKeyFromBytes(bytesOf(t, "4646464646464646464646464646464646464646464646464646464646464646"))
	sender, err := crypto.PubkeyAddress(priv.PubKey().SerializeUncompressed())
	if err != nil {
		t.Fatal(err)
	}
	depositor := crypto.AddressToDID(sender)
	net := big.NewInt(1e18 - 1e14)
	if got := GetBalance(depositor, "eth"); got.Sign() != 0 {
		t.Fatalf("depositor's Magi account holds %s, want nothing (EXPLICIT-1)", got)
	}
	if got := getOwedHome(depositor, "eth"); got.Cmp(net) != 0 {
		t.Fatalf("owed home %s, want %s (1 ETH less the fee)", got, net)
	}
	if got := GetBalance(constants.OwedHomeHoldAccount, "eth"); got.Cmp(net) != 0 {
		t.Fatalf("owed-home hold %s, want %s", got, net)
	}
	if feeBalance("eth").Cmp(big.NewInt(1e14)) != 0 {
		t.Fatalf("fee account %s after a deposit, want the 1e14 proving fee", feeBalance("eth"))
	}
	if getGasReserve().Sign() != 0 {
		t.Fatalf("reserve %s after a deposit, want 0 (no deposit tax)", getGasReserve())
	}
	if s := GetSupply("eth"); s.User.Cmp(big.NewInt(1e18)) != 0 || s.Active.Cmp(big.NewInt(1e18)) != 0 {
		t.Fatalf("supply %+v, want 1 ETH user and active (the fee is user supply)", s)
	}
	if got := getRefundable(depositor, "eth"); got.Sign() != 0 {
		t.Fatalf("refundable %s, want nothing: it is owed home, not left on the account", got)
	}
	ethInvariant(t, "after a deposit that paid the proving fee")
}

// to_reserve funds the gas reserve that pays for withdrawals; it is the
// operator's top-up and pays no proving fee.
func TestDEPOSITPROOFFEE1_ToReserveIsFree(t *testing.T) {
	w := newRP7World(t)
	SetProofFee("eth", big.NewInt(1e14))
	if err := mapVaultETH(t, w, big.NewInt(1e17), []byte("to_reserve=1")); err != nil {
		t.Fatalf("the top-up: %v", err)
	}
	if got := getGasReserve(); got.Cmp(big.NewInt(1e17)) != 0 {
		t.Fatalf("reserve %s, want the whole 0.1 ETH", got)
	}
	if feeBalance("eth").Sign() != 0 {
		t.Fatalf("fee account %s after a to_reserve top-up, want nothing", feeBalance("eth"))
	}
}

// A swap paid from Ethereum swaps what is left after the proving fee: the
// router is handed the net amount, and a swap that does not run is owed home
// net (its send home then pays the withdrawal fee).
func TestDEPOSITPROOFFEE1_SwapDepositRoutesTheNetAmount(t *testing.T) {
	for _, revert := range []bool{false, true} {
		w := newRP7World(t)
		SetProofFee("eth", big.NewInt(1e14))
		sdk.StateSetObject(constants.RouterContractIdKey, "vsc1router")
		var payloads []string
		sdk.StubSetContractCallResponder(func(contractId, method, payload string) *string {
			payloads = append(payloads, payload)
			r := `{"ok":true,"result":"{}"}`
			if revert {
				r = `{"ok":false,"error":"reverted"}`
			}
			return &r
		})
		memo := "swap_to=hive:bob&asset_out=hbd&min_amount_out=9&destination_chain=HIVE"
		n, _, nodes := w.mine(1, depositLog(DepositContractAddress(rp7Vault), rp7User, [20]byte{}, big.NewInt(1e18), memo))
		if err := mapContract(n, nodes, 0); err != nil {
			t.Fatalf("revert=%v: %v", revert, err)
		}
		if feeBalance("eth").Cmp(big.NewInt(1e14)) != 0 {
			t.Fatalf("revert=%v: fee account %s, want 1e14", revert, feeBalance("eth"))
		}
		if len(payloads) == 0 || !strings.Contains(strings.Join(payloads, " "), `"amount_in":"999900000000000000"`) {
			t.Fatalf("revert=%v: router payloads %v, want the net 999900000000000000 and never the gross", revert, payloads)
		}
		// The stub router pulls nothing, so in both cases the whole net amount
		// is left and owed home (R2); never the gross.
		if got := getOwedHome(crypto.AddressToDID(rp7User), "eth"); got.Cmp(big.NewInt(1e18-1e14)) != 0 {
			t.Fatalf("revert=%v: owed home %s, want 1 ETH less the fee", revert, got)
		}
		if s := GetSupply("eth"); s.User.Cmp(big.NewInt(1e18)) != 0 {
			t.Fatalf("revert=%v: supply %+v, want 1 ETH user", revert, s)
		}
	}
}
