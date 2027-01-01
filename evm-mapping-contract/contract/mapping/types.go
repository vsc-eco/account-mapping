package mapping

import (
	"evm-mapping-contract/contract/constants"
	"math/big"
)

type MapParams struct {
	TxData       VerificationRequest `json:"tx_data"`
	Instructions []string            `json:"instructions"`
}

type VerificationRequest struct {
	BlockHeight    uint64 `json:"block_height"`
	TxIndex        uint64 `json:"tx_index"`
	RawHex         string `json:"raw_hex"`
	MerkleProofHex string `json:"merkle_proof_hex"`
	LogIndex       uint64 `json:"log_index"`
	TokenAddress   string `json:"token_address"`
	DepositType    string `json:"deposit_type"` // "eth", "erc20" or "contract" (RP-7)
	// deposit_type "contract" (RP-7), and "erc20" in place of raw_hex +
	// merkle_proof_hex (ERC20-PAYLOAD-1): base64 of the concatenated
	// receipt-trie MPT nodes; the leaf is the receipt (not sent on its own, EVM-T1).
	ReceiptProof string `json:"receipt_proof,omitempty"`
	// deposit_type "eth", in place of raw_hex + merkle_proof_hex (ETH-PAYLOAD-1):
	// base64 of the concatenated tx-trie MPT nodes; the leaf is the raw tx (not
	// sent on its own), as confirmSweep's tx_proof.
	TxProof string `json:"tx_proof,omitempty"`
}

type TransferParams struct {
	Amount       string `json:"amount"`
	To           string `json:"to"`
	From         string `json:"from"`
	Asset        string `json:"asset"`
	TokenAddress string `json:"token_address"`
	DeductFee    bool   `json:"deduct_fee"`
	MaxFee       string `json:"max_fee"`
	// GLAM-1: an ETH withdrawal's L1 gas limit (0 = the owner-set default).
	// Within ETHTransferGas..MaxETHGasLimit. A token's is set at registration.
	GasLimit uint64 `json:"gas_limit"`
	// RefundTo (unmapETH / unmapERC20, contract callers only): the Magi
	// account a refund of this withdrawal goes to instead of the caller. A
	// contract that withdraws on a user's behalf (the DEX router settling a
	// swap to Ethereum) cannot spend a refund credited to itself; naming the
	// user keeps the money theirs (THORChain's refund address, Across's
	// depositor).
	RefundTo string `json:"refund_to,omitempty"`
	// ReturnAsset (with a hive: refund_to, contract callers only) is the
	// HIVE or HBD the payout's swap was paid with from Hive. If the L1 transfer
	// reverts, the refund is swapped back to it and sent to refund_to on Hive
	// (THORChain's reverse swap of a failed outbound), not credited to a Magi
	// balance.
	ReturnAsset string `json:"return_asset,omitempty"`
	// ReturnMin (with return_asset) is the least of it, in its base units, the
	// whole withdrawal must swap back to (the swap's own rate less a
	// tolerance): the swap back runs at a time any relayer picks, so without a
	// floor it could be sandwiched. Scaled to what is refunded.
	ReturnMin string `json:"return_min,omitempty"`
}

type AllowanceParams struct {
	Spender string `json:"spender"`
	Amount  string `json:"amount"`
	Asset   string `json:"asset"`
}

type RegisterTokenParams struct {
	Address       string `json:"address"`
	Symbol        string `json:"symbol"`
	Decimals      uint8  `json:"decimals"`
	MinWithdrawal int64  `json:"min_withdrawal"`
	// USDC-1 (option B): token units kept from a withdrawal whose L1 transfer
	// reverts (e.g. to a blacklisted address); the rest is refunded. 0 = none.
	// Must not exceed MinWithdrawal, so a refund is never negative.
	RevertFee int64 `json:"revert_fee"`
	// USDC-GAS-1: the L1 gas limit for this token's transfer (0 = the default
	// ERC20TransferGas); within MinTokenGasLimit..MaxTokenGasLimit.
	GasLimit uint64 `json:"gas_limit"`
}

type TokenInfo struct {
	Symbol        string `json:"symbol"`
	Decimals      uint8  `json:"decimals"`
	MinWithdrawal int64  `json:"min_withdrawal"`
	RevertFee     int64  `json:"revert_fee"`
	GasLimit      uint64 `json:"gas_limit"`
}

// MinDeposit is the smallest deposit of the token that is credited (DUST-1):
// a tenth of its minimum withdrawal.
func (t *TokenInfo) MinDeposit() int64 { return t.MinWithdrawal / constants.MinDepositDivisor }

// ConfirmSpendRequest carries both tx and receipt proofs for withdrawal
// confirmation. W4 Cluster E CRIT #5 + HIGH #13 (D-E-1 + D-E-2 LOCKED): the
// payload is 8 TOP-LEVEL fields: 4 proof legs + 4 intent reference fields.
//
// EVM-T1: the proofs travel as base64 and the tx and receipt are not sent on
// their own. They are the leaves the two proofs prove, so the contract takes
// them from mpt.VerifyProof. With hex proofs and both leaves sent twice, a
// confirmSpend for a withdrawal mined late in a large L1 block went over the
// node's 8,192-byte contract-payload cap (MAX_CONTRACT_PAYLOAD_SIZE), failed on
// every node, and froze every withdrawal behind it (only one may be pending).
// Adding the intent fields lets the contract verify the TSS-signed L1 tx
// matches the on-chain PendingSpend (closes HIGH #13: TSS quorum can sign
// arbitrary L1 tx). Validation order in HandleConfirmSpend per D-E-2:
//  1. Entry-point intent binding (all 4 IntentX must equal PendingSpend)
//  2. recoveredSender == ps.VaultAtQueue (snapshotted vault from Cluster F)
//  3. parsedTx.To / parsedTx.Value / asset binding (defense-in-depth)
//
// Wire-format authority: `confirmSpendSchema()` wasmexport in main.go
// returns this struct's canonical schema JSON for bot startup introspection.
type ConfirmSpendRequest struct {
	// Proof legs
	BlockHeight  uint64 `json:"block_height"`
	TxIndex      uint64 `json:"tx_index"`
	TxProof      string `json:"tx_proof"`      // base64: concatenated tx-trie MPT nodes, leaf = the raw tx
	ReceiptProof string `json:"receipt_proof"` // base64: concatenated receipt-trie MPT nodes, leaf = the receipt
	// Intent reference (4 NEW — HIGH #13 D-E-1). Contract MUST verify all 4
	// match the looked-up PendingSpend BEFORE proof verification.
	IntentNonce  uint64 `json:"intent_nonce"`  // PendingSpend.Nonce
	IntentTo     string `json:"intent_to"`     // PendingSpend.To
	IntentAmount string `json:"intent_amount"` // PendingSpend.Amount as a decimal-wei string (big.Int/wei migration — JSON-number precision is unsafe for >2^53 wei across non-Go bots)
	IntentAsset  string `json:"intent_asset"`  // PendingSpend.Asset
}

// L1ProofOfDrop — W4 Cluster E CRIT #26 + CRIT #27 (D-E-4 LOCKED).
//
// SHIPPED STATE (DS-F2 round4): Type A is the ONLY accepted proof shape.
// Type B is DISABLED pending team review (LOCKED-D-E-4). See verifyL1ProofOfDrop
// in handlers.go for the H-SM2 explanation: a higher-nonce tx proves the
// original nonce was CONSUMED but NOT that it was dropped (vs. succeeded),
// so Type B admits double-spend and requires a full wire-format redesign.
// Bot implementations MUST use Type A exclusively.
//
//  - Type A "reverted-receipt" (ACTIVE): receipt-trie MPT proof showing the
//    L1 tx at the cleared/expired nonce was mined with `status=0` (reverted).
//    Reuses the receipt-trie infrastructure from HandleConfirmSpend (CRIT #1).
//    Vault-sender binding via ecrecover against ps.VaultAtQueue.
//
//  - Type B "block_inclusion_without_tx" (DISABLED — LOCKED-D-E-4): wire fields
//    are still present in this struct for forward-compatibility with a future
//    sound redefinition, but verifyL1ProofOfDrop returns an error for this type.
//    Do NOT use in production until team review removes the disable gate.
//
// LOCKED wire format (this manifest — closes the W1 deferral flagged in
// MILO-REVIEW §1 Cluster E CONCERNS):
//
//	{
//	  "type":              "reverted_receipt" | "block_inclusion_without_tx",
//	  "block_height":      uint64,            // finalized L1 height of the proof
//	  "tx_index":          uint64,            // tx index for type A; unused for type B (disabled)
//	  "tx_nonce":          uint64,            // L1 nonce being proven cleared (== ps.Nonce)
//	  // Type A only, empty for type B. base64, and the receipt and tx are the
//	  // proven leaves (EVM-T1: the same 8,192-byte cap as ConfirmSpendRequest)
//	  "receipt_proof":     "...",             // concatenated receipt-trie MPT nodes; leaf = receipt with status=0
//	  "tx_proof":          "...",             // concatenated tx-trie MPT nodes at the same tx_index; leaf = raw tx
//	  // Type B fields (present for forward-compat; ignored while disabled)
//	  "tx_at_index_hex":   "0x...",
//	  "tx_proof_hex":      "0x...",
//	  "vault_nonce_proof_hex": "0x..."
//	}
//
// Verification path (Type A only — Type B is disabled):
//  - Type A: blocklist.GetHeader(BlockHeight) → header.ReceiptsRoot →
//    mpt.VerifyProof(rcptRoot, rlp(TxIndex), proofNodes) → receipt.Status == 0
//    AND receipt's parsed nonce field MUST equal TxNonce. Reject otherwise.
//    ecrecover binds the proven tx's sender to ps.VaultAtQueue.
//
// Mainnet/testnet posture: Type A requires a header already anchored via the
// ZK light client (per the ZK architecture note above). The bot MUST NOT
// supply a header that has not been ingested by HandleAddBlocks.
type L1ProofOfDrop struct {
	Type               string `json:"type"`                      // "reverted_receipt" or "block_inclusion_without_tx"
	BlockHeight        uint64 `json:"block_height"`              // finalized L1 height
	TxIndex            uint64 `json:"tx_index"`                  // index within block
	TxNonce            uint64 `json:"tx_nonce"`                  // L1 nonce being cleared
	ReceiptProof       string `json:"receipt_proof,omitempty"`   // type A, base64
	TxProof            string `json:"tx_proof,omitempty"`        // type A, base64
	TxAtIndexHex       string `json:"tx_at_index_hex,omitempty"` // type B
	TxProofHex         string `json:"tx_proof_hex,omitempty"`
	VaultNonceProofHex string `json:"vault_nonce_proof_hex,omitempty"` // optional safety hint (type B)
}

// L1ProofTypeRevertedReceipt / L1ProofTypeBlockInclusion — canonical type
// strings. Implementing handlers compare against these constants; do NOT
// inline string literals.
const (
	L1ProofTypeRevertedReceipt = "reverted_receipt"
	L1ProofTypeBlockInclusion  = "block_inclusion_without_tx"
	L1ProofTypeTheftCleared    = "theft_cleared" // clearNonce only, with tx_nonce
)

// W4 Cluster E payload structs for the new wasmexports. The handler-side
// JSON unmarshal sites are in main.go; payload shape is part of the wire
// contract surfaced via confirmSpendSchema-style introspection (lifecycle
// payloads do NOT have their own introspection export — the proof shape
// is documented in this file and via the W1/W4 manifests).

// ClearNonceParams — W4 Cluster E B-E-4 + S-E-v17-2 (clearNonce wasmexport
// shape change). Pre-fix wasmexport ignored its input with `_ *string`,
// making the proof unreachable. Post-fix takes this struct via the
// propose/execute payload bytes.
type ClearNonceParams struct {
	Proof L1ProofOfDrop `json:"proof"`
}

// ExpireWithdrawalParams — W4 Cluster E CRIT #26 (D-E-3). Nonce names the
// confirmed-head withdrawal to expire; proof is MANDATORY on ALL paths
// (DS-F2 round4 / F3b fix). The window governs only WHO may call (pre-window:
// original withdrawer only; post-window: anyone), not WHETHER proof is
// required. Omitting proof risks refunding a withdrawal that actually succeeded
// on L1 (double-spend); any caller must supply a Type-A L1ProofOfDrop.
type ExpireWithdrawalParams struct {
	Nonce uint64        `json:"nonce"`
	Proof L1ProofOfDrop `json:"proof"`
}

// RollWithdrawalParams names the confirmed-head withdrawal to roll back (D3).
type RollWithdrawalParams struct {
	Nonce uint64 `json:"nonce"`
}

// CancelMyWithdrawalParams — W4 Cluster E CRIT #26 companion. Proof
// MANDATORY (must NOT race in-flight L1 tx confirmation).
type CancelMyWithdrawalParams struct {
	Nonce uint64        `json:"nonce"`
	Proof L1ProofOfDrop `json:"proof"`
}

// Parsed EIP-1559 transaction fields
type ParsedTx struct {
	ChainId uint64
	Nonce   uint64
	To      [20]byte
	Value   []byte // big-endian uint256
	Data    []byte
	V       byte
	R       []byte
	S       []byte
	// GasTipCap and GasFeeCap (EVM-FEE-1): the signed priority fee and fee
	// cap (legacy / EIP-2930: both the gas price). 0 when unreadable.
	GasTipCap uint64
	GasFeeCap uint64
	// Type is the EIP-2718 type (0 legacy), Gas the gas limit, and ExtraLists
	// whether the tx carries anything the bridge never signs: a non-empty access
	// list, an EIP-7702 authorization list, or blob fields
	// (EVM-THEFT-FEE-SUBSTITUTION-BLIND-1).
	Type       byte
	Gas        uint64
	ExtraLists bool
}

// DexInstruction for swap routing
type DexInstruction struct {
	Type             string `json:"type"`
	Version          string `json:"version"`
	AssetIn          string `json:"asset_in"`
	AmountIn         string `json:"amount_in"`
	AssetOut         string `json:"asset_out"`
	Recipient        string `json:"recipient"`
	DestinationChain string `json:"destination_chain"`
	// A8 (DX-H5 on BTC): the depositor's slippage floor, passed to the router
	// unchanged; the router and the DEX enforce it.
	MinAmountOut *string `json:"min_amount_out,omitempty"`
	// AFFILIATE-HBD-1: the interface's fee, the depositor's own instruction
	// (beneficiary / ref_bps, short b / r); the router takes it at the swap's
	// HBD point and caps it.
	Beneficiary *string `json:"beneficiary,omitempty"`
	RefBps      *uint64 `json:"ref_bps,omitempty"`
	// The depositor's limit on what the payout pays for its transaction on the
	// destination chain (max_fee, short f): sats for a Bitcoin payout, wei of gas
	// for one on Ethereum. The router passes it to the withdrawal, which refuses
	// a higher fee; the swap then does not run and the deposit is owed home.
	MaxFee *int64 `json:"max_fee,omitempty"`
	// Where the router refunds a settlement that fails after the swap (an L1
	// withdrawal whose receipt fails): the depositor, never this contract.
	ReturnAddress *ReturnAddress `json:"return_address,omitempty"`
}

type ReturnAddress struct {
	Chain   string `json:"chain"`
	Address string `json:"address"`
}

// Parsed receipt log
type ParsedLog struct {
	Address [20]byte
	Topics  [][32]byte
	Data    []byte
}

// QueuedWithdrawal (RP-11) is a validated, debited withdrawal waiting for a
// vault nonce. It is priced when it is issued (drainWithdrawalQueue), not
// here: the newest proven header may be hours old while the bridge is idle.
type QueuedWithdrawal struct {
	Seq          uint64 `json:"seq"`
	From         string `json:"from"`
	To           string `json:"to"`
	Asset        string `json:"asset"`
	TokenAddress string `json:"token_address,omitempty"`
	// Amount is what the caller asked to withdraw (ETH: before a netted fee).
	Amount *big.Int `json:"amount"`
	// Debit is what left the owner's balance: ETH = Amount + FeeCap (fee on
	// top) or Amount (DeductFee); ERC-20 = Amount. Refunded in full on cancel.
	Debit *big.Int `json:"debit"`
	// FeeCap (ETH only) is the fee the request set aside: inside Debit for a
	// fee on top. The unused part is refunded at issue. An entry queued before
	// EVM-QCAP-1 has no MaxFee, and its FeeCap is also its limit.
	FeeCap    *big.Int `json:"fee_cap,omitempty"`
	DeductFee bool     `json:"deduct_fee,omitempty"`
	// ERC-20: snapshotted from the token registry at request time.
	RevertFee *big.Int `json:"revert_fee,omitempty"`
	GasLimit  uint64   `json:"gas_limit,omitempty"`
	// MaxFee is the caller's limit on the fee. ERC-20: the caller's cap on the
	// reserve-paid gas, if set. ETH (EVM-QCAP-1): what the request authorized,
	// the caller's max_fee or else the default cap; the priced fee must not
	// exceed it, however long the entry waited.
	MaxFee *big.Int `json:"max_fee,omitempty"`
	// ChargeRise (ETH, fee on top) marks the owner's own direct withdrawal: a
	// fee that rose above FeeCap while it waited, within MaxFee, is charged
	// from the owner's balance at issue, as the BTC mapping contract's drain
	// charges a queued unmap the rest of its miner fee (WQ-1). A contract's or
	// an allowance spender's withdrawal is refunded instead (BTC never queues
	// those).
	ChargeRise bool `json:"charge_rise,omitempty"`
	// RefundTo: where refunds go when a contract withdrew for a user (see
	// TransferParams.RefundTo); empty = From.
	RefundTo string `json:"refund_to,omitempty"`
	// Payout marks a withdrawal a contract requested (a router swap's payout)
	// or the sendHome of what a swap owes home: funds of a user who may not
	// hold a Magi balance at all. Its gas is charged at the expected cost and
	// never refunded (THORChain's outbound fee; payoutGasFee), and nothing
	// about its price refunds it: when it cannot be sent it waits in the queue
	// and is sent when it can (THORChain retries an outbound until it goes out,
	// LackSigning). A pause still refuses it (THORChain refunds an inbound
	// during a halt).
	Payout bool `json:"payout,omitempty"`
	// ReturnAsset, ReturnMin: TransferParams', carried into the pending spend.
	ReturnAsset string   `json:"return_asset,omitempty"`
	ReturnMin   *big.Int `json:"return_min,omitempty"`
	// Attempt counts this payout's earlier sends (a roll sends it again).
	Attempt uint8 `json:"attempt,omitempty"`
}

// refundAccount is where q's refunds go and whose queue slots it uses.
func (q *QueuedWithdrawal) refundAccount() string {
	if q.RefundTo != "" {
		return q.RefundTo
	}
	return q.From
}

// CancelQueuedParams names the queue entry to cancel (cancelQueuedWithdrawal).
type CancelQueuedParams struct {
	Seq uint64 `json:"seq"`
}
