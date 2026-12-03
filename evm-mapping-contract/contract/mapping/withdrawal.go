package mapping

import (
	"encoding/json"
	"errors"
	"evm-mapping-contract/contract/abi"
	"evm-mapping-contract/contract/constants"
	ce "evm-mapping-contract/contract/contracterrors"
	"evm-mapping-contract/contract/crypto"
	"evm-mapping-contract/contract/rlp"
	"evm-mapping-contract/sdk"
	"math/big"
	"strconv"
)

func GetConfirmedNonce() uint64 {
	data := sdk.StateGetObject(constants.NonceConfirmedKey)
	if data == nil {
		return 0
	}
	v, _ := strconv.ParseUint(*data, 10, 64)
	return v
}

func SetConfirmedNonce(n uint64) {
	sdk.StateSetObject(constants.NonceConfirmedKey, strconv.FormatUint(n, 10))
}

func GetPendingNonce() uint64 {
	data := sdk.StateGetObject(constants.NoncePendingKey)
	if data == nil {
		return 0
	}
	v, _ := strconv.ParseUint(*data, 10, 64)
	return v
}

func SetPendingNonce(n uint64) {
	sdk.StateSetObject(constants.NoncePendingKey, strconv.FormatUint(n, 10))
}

func HasPendingWithdrawal() bool {
	return GetPendingNonce() > GetConfirmedNonce()
}

// WithdrawNonceHolder is the superseded generation still holding the
// withdrawal nonces for the withdrawals it had in flight at its cut-over
// (ROT-HALT-1); ok is false once they belong to the active generation.
func WithdrawNonceHolder() (uint32, bool) {
	s := sdk.StateGetObject(constants.WithdrawNonceHolderKey)
	if s == nil {
		return 0, false
	}
	g, err := strconv.ParseUint(*s, 10, 32)
	return uint32(g), err == nil
}

// withdrawalNoncesHeld reports whether new withdrawals must wait because a
// superseded generation's in-flight withdrawals still hold the nonces. Once
// they have all settled it hands the nonces to the active generation (they
// restart at 0 for its address) and reports false.
func withdrawalNoncesHeld() bool {
	if _, held := WithdrawNonceHolder(); !held {
		return false
	}
	if HasPendingWithdrawal() {
		return true
	}
	sdk.StateDeleteObject(constants.NonceConfirmedKey)
	sdk.StateDeleteObject(constants.NoncePendingKey)
	sdk.StateDeleteObject(constants.WithdrawNonceHolderKey)
	return false
}

// holdsInFlightWithdrawals reports whether gen still has withdrawals in flight
// from before its cut-over: it is not empty, whatever its books say.
func holdsInFlightWithdrawals(gen uint32) bool {
	h, held := WithdrawNonceHolder()
	return held && h == gen && HasPendingWithdrawal()
}

// WithdrawCeiling is the first L1 nonce of superseded generation gen after the
// withdrawals it issued while active.
func WithdrawCeiling(gen uint32) (uint64, bool) {
	s := sdk.StateGetObject(constants.WithdrawCeilingPrefix + strconv.FormatUint(uint64(gen), 10))
	if s == nil {
		return 0, false
	}
	n, err := strconv.ParseUint(*s, 10, 64)
	return n, err == nil
}

// PendingSpend — LOCKED 8-field struct (W1 D-F-3 + W4 Step 3, v19 §AQ + v20 §BE,
// coordinated with Cluster E). VaultAtQueue is the vault L1 address SNAPSHOT
// at unmapETH/unmapERC20/unmapFrom queue time, stored as a 0x-prefixed
// 20-byte hex string. HandleConfirmSpend ecrecovers against this snapshot
// (NOT the current vault) to close HIGH #29 (setVault orphans pending).
//
// Storage format is JSON (v18 §AE migration from pipe-delimited positional).
// Pre-upgrade pipe-delimited entries are NOT migrated — testnet operators
// clear all ps-* keys per W0 P0 / Cluster E clearTestnetState before
// update_contract; mainnet is a fresh deploy so no migration window.
//
// TokenAddress is DROPPED (renamed+retyped to VaultAtQueue per W4 Step 3
// "rename-and-retype, not an addition") — token information for ERC-20
// receipts is recovered from constants.TxSpendsPrefix entries written
// by future versions, or via the unsigned tx hex itself. ERC-20 handler
// path now carries TokenAddress in PendingSpend as well; see field below.
//
// big.Int/wei DENOMINATION (replaces the W4 Cluster A Step 3b gwei scaling):
//   - When Asset == "eth", Amount is in full WEI (1 ETH = 1e18 wei). It is a
//     *big.Int, so there is no int64 ceiling — whale withdrawals fit exactly
//     (HIGH #38 closed structurally) and NO sub-gwei dust is dropped: the L1
//     unsigned tx value equals Amount verbatim.
//   - When Asset != "eth" (any ERC-20 / native token), Amount is in the
//     token-native unit (USDC = 6 decimals). NO scaling applied.
//   - JSON round-trips via *big.Int's marshaler (a decimal number token);
//     GetPendingSpend defends against a nil Amount on legacy/garbage reads.
type PendingSpend struct {
	Nonce         uint64   `json:"nonce"`
	Amount        *big.Int `json:"amount"`
	From          string   `json:"from"`
	To            string   `json:"to"`
	Asset         string   `json:"asset"`
	UnsignedTxHex string   `json:"unsigned_tx_hex"`
	BlockHeight   uint64   `json:"block_height"`
	VaultAtQueue  string   `json:"vault_at_queue"`
	// TokenAddress is kept for ERC-20 confirmSpend validation (the receipt
	// proof needs to know which token contract the tx targeted). This is
	// NOT one of the 8 cross-cluster-coordinated fields — it is an
	// internal contract field and the JSON tag is omitempty so the field
	// is absent for ETH withdrawals.
	TokenAddress string `json:"token_address,omitempty"`
	// RefundTo: where a refund goes when a contract withdrew for a user
	// (QueuedWithdrawal.RefundTo); empty = From.
	RefundTo string `json:"refund_to,omitempty"`
	// ReturnAsset: a revert swaps the refund back to this Hive asset and sends
	// it to RefundTo on Hive (refundRevertedWithdrawal). Payouts only.
	ReturnAsset string `json:"return_asset,omitempty"`
	// ReturnMin: the least of ReturnAsset a refund of the whole Amount must
	// swap back to (scaled to the refund).
	ReturnMin *big.Int `json:"return_min,omitempty"`
	// GasCost is the gas-reserve amount (full wei) deducted when this
	// withdrawal was submitted. Refunded by HandleConfirmSpend's failure
	// branch (pentest finding EVM-C4). *big.Int + omitempty so ETH paths
	// (which charge the fee to the user balance, not the reserve) leave it
	// nil and absent; JSON marshal/unmarshal carry it automatically.
	GasCost *big.Int `json:"gas_cost,omitempty"`
	// Rolled is set by rollWithdrawal (D3): UnsignedTxHex is then a 0-value
	// self-transfer at Nonce, and confirmSpend accepts either that or the
	// withdrawal itself, whichever mined.
	Rolled bool `json:"rolled,omitempty"`
	// RevertFee (USDC-1 B, ERC-20) is kept from the refund if the L1 transfer
	// mines and reverts; snapshotted from the token registry at request time.
	RevertFee *big.Int `json:"revert_fee,omitempty"`
	// GasLimit is the L1 gas limit the withdrawal was signed with (USDC-GAS-1
	// for a token, GLAM-1 for ETH; 0 = ERC20TransferGas / ETHTransferGas);
	// replaceWithdrawal reuses it.
	GasLimit uint64 `json:"gas_limit,omitempty"`
	// SignedMaxFee and SignedMaxGas are the largest gas x fee cap and gas limit
	// of every version the bridge has signed at this nonce (the original, each
	// replacement, a roll), whatever the reserve could prepay
	// (EVM-THEFT-FEE-SUBSTITUTION-BLIND-1). nil on a spend signed before the
	// field existed: content is then checked as before.
	SignedMaxFee *big.Int `json:"smf,omitempty"`
	SignedMaxGas uint64   `json:"smg,omitempty"`
	// OPTION-2: a contract's payout (Payout) that a roll keeps from L1 is sent
	// again (Attempt counts its earlier sends).
	Payout  bool  `json:"payout,omitempty"`
	Attempt uint8 `json:"attempt,omitempty"`
}

func StorePendingSpend(ps PendingSpend) {
	key := constants.TxSpendsPrefix + strconv.FormatUint(ps.Nonce, 10)
	// v18 §AE: switch from pipe-delimited positional to JSON. Adding the
	// VaultAtQueue field would silently break the positional parser for
	// pre-upgrade entries (len(fields)==7 path), so the storage format
	// changes atomically with the new field. EVM-C4's GasCost rides along
	// in the JSON automatically (tagged field).
	jsonBytes, err := json.Marshal(ps)
	if err != nil {
		sdk.Revert("pendingSpend marshal failed", "storePendingSpend")
		return
	}
	sdk.StateSetObject(key, string(jsonBytes))
}

// refundAccount is where a refund of ps goes.
func (ps *PendingSpend) refundAccount() string {
	if ps.RefundTo != "" {
		return ps.RefundTo
	}
	return ps.From
}

// isWithdrawer reports whether id may act on ps as its owner (cancel, early
// expire): the withdrawer, or the account its refunds go to.
func (ps *PendingSpend) isWithdrawer(id string) bool {
	return crypto.SameIdentity(id, ps.From) || (ps.RefundTo != "" && crypto.SameIdentity(id, ps.RefundTo))
}

func GetPendingSpend(nonce uint64) *PendingSpend {
	key := constants.TxSpendsPrefix + strconv.FormatUint(nonce, 10)
	data := sdk.StateGetObject(key)
	if data == nil {
		return nil
	}
	ps := &PendingSpend{}
	if err := json.Unmarshal([]byte(*data), ps); err != nil {
		// Defensive: if a pre-upgrade pipe-delimited entry somehow
		// survived testnet state clearing, JSON unmarshal will fail.
		// Returning nil routes the caller to "no pending spend" rather
		// than silently producing a zero-VaultAtQueue PendingSpend.
		return nil
	}
	// Defensive: a legacy/garbage entry missing the amount field leaves
	// Amount nil; normalize to zero so downstream big.Int arithmetic
	// (refunds, Cmp, supply restore) never nil-panics.
	if ps.Amount == nil {
		ps.Amount = new(big.Int)
	}
	ps.Nonce = nonce
	return ps
}

func DeletePendingSpend(nonce uint64) {
	key := constants.TxSpendsPrefix + strconv.FormatUint(nonce, 10)
	sdk.StateDeleteObject(key)
	clearSpendGasShares(nonce) // EVM-FEE-1: gx-/gt- go with the spend
}

// BuildETHWithdrawalTx constructs an EIP-1559 transaction for native ETH
// withdrawal at 21,000 gas (the vault's self-sends use it as is).
func BuildETHWithdrawalTx(chainId, nonce, gasTipCap, gasFeeCap uint64, to [20]byte, amount *big.Int) []byte {
	return BuildETHWithdrawalTxGas(chainId, nonce, gasTipCap, gasFeeCap, to, amount, 0)
}

// BuildETHWithdrawalTxGas is BuildETHWithdrawalTx with the withdrawal's gas
// limit (GLAM-1); 0 means ETHTransferGas.
func BuildETHWithdrawalTxGas(chainId, nonce, gasTipCap, gasFeeCap uint64, to [20]byte, amount *big.Int, gas uint64) []byte {
	return buildEIP1559Tx(chainId, nonce, gasTipCap, gasFeeCap, ETHGasLimit(gas), to, amount, nil)
}

// ETHGasLimit is the effective L1 gas limit for an ETH withdrawal.
func ETHGasLimit(gas uint64) uint64 {
	if gas == 0 {
		return constants.ETHTransferGas
	}
	return gas
}

// BuildERC20WithdrawalTx constructs an EIP-1559 transaction calling ERC-20 transfer.
func BuildERC20WithdrawalTx(
	chainId, nonce, gasTipCap, gasFeeCap uint64,
	tokenAddr, recipient [20]byte,
	amount *big.Int,
) []byte {
	return BuildERC20WithdrawalTxGas(chainId, nonce, gasTipCap, gasFeeCap, tokenAddr, recipient, amount, 0)
}

// BuildERC20WithdrawalTxGas is BuildERC20WithdrawalTx with the token's L1 gas
// limit (USDC-GAS-1); 0 means ERC20TransferGas.
func BuildERC20WithdrawalTxGas(
	chainId, nonce, gasTipCap, gasFeeCap uint64,
	tokenAddr, recipient [20]byte,
	amount *big.Int,
	gas uint64,
) []byte {
	calldata := abi.EncodeTransfer(recipient, amount)
	return buildEIP1559Tx(
		chainId,
		nonce,
		gasTipCap,
		gasFeeCap,
		TokenGasLimit(gas),
		tokenAddr,
		big.NewInt(0),
		calldata,
	)
}

// TokenGasLimit is the effective L1 gas limit for an ERC-20 transfer.
func TokenGasLimit(gas uint64) uint64 {
	if gas == 0 {
		return constants.ERC20TransferGas
	}
	return gas
}

func buildEIP1559Tx(chainId, nonce, gasTipCap, gasFeeCap, gas uint64, to [20]byte, value *big.Int, data []byte) []byte {
	unsignedRLP := rlp.EncodeList(
		rlp.EncodeUint64(chainId),
		rlp.EncodeUint64(nonce),
		rlp.EncodeUint64(gasTipCap),
		rlp.EncodeUint64(gasFeeCap),
		rlp.EncodeUint64(gas),
		rlp.EncodeAddress(to),
		rlp.EncodeBigInt(value),
		rlp.EncodeBytes(data),
		rlp.EncodeList(), // empty access list
	)
	// EIP-1559 sighash: keccak256(0x02 || unsignedRLP)
	return append([]byte{0x02}, unsignedRLP...)
}

// ComputeSighash computes the hash to sign for an EIP-1559 transaction.
func ComputeSighash(unsignedTxWithPrefix []byte) []byte {
	return crypto.Keccak256(unsignedTxWithPrefix)
}

// AttachSignature creates the final signed transaction from the unsigned tx and signature.
func AttachSignature(unsignedTxWithPrefix []byte, v byte, r, s []byte) ([]byte, error) {
	if len(unsignedTxWithPrefix) < 2 || unsignedTxWithPrefix[0] != 0x02 {
		return nil, ce.NewContractError(ce.ErrInput, "not an EIP-1559 tx")
	}

	// Decode the unsigned list
	items, err := rlp.DecodeList(unsignedTxWithPrefix[1:])
	if err != nil {
		return nil, err
	}
	if len(items) != 9 {
		return nil, ce.NewContractError(ce.ErrInput, "expected 9 unsigned fields")
	}

	// Re-encode with signature: 9 unsigned fields + v, r, s
	encodedItems := make([][]byte, 12)
	for i := 0; i < 9; i++ {
		if items[i].IsList {
			encodedItems[i] = rlp.EncodeList()
		} else {
			encodedItems[i] = rlp.EncodeBytes(items[i].AsBytes())
		}
	}
	encodedItems[9] = rlp.EncodeUint64(uint64(v))
	encodedItems[10] = rlp.EncodeBytes(r)
	encodedItems[11] = rlp.EncodeBytes(s)

	signedRLP := rlp.EncodeList(encodedItems...)
	return append([]byte{0x02}, signedRLP...), nil
}

// NonceAdvance — W4 Cluster E §11.1 / D-E-6 LOCKED. Compare-and-set helper
// shared between HandleClearNonce (CRIT #27) and HandleExpireWithdrawal
// (CRIT #26). Both paths can advance the confirmed nonce; without a CAS,
// a same-block race would advance the counter twice and skip a subsequent
// withdrawal nonce (queue jam).
//
// Semantics: nonce advances by `by` IFF GetConfirmedNonce() == ps.Nonce
// AND the PendingSpend at ps.Nonce still exists in state. If either
// precondition fails (the other path already won), this is a no-op and
// returns false. Callers SHOULD treat false as "another handler already
// advanced — nothing more to do here" — NOT as an error.
//
// ARCHITECTURAL ASSUMPTION (B-E-3 fix — REQUIRED COMMENT per W4 Step 5):
// this mutex relies on sequential L2 transaction execution within Magi
// blocks. The Magi state engine processes transactions one at a time
// within a block — two concurrent WASM contract calls CANNOT interleave
// mid-execution. If Magi ever introduces concurrent WASM dispatch, this
// CAS must be replaced with a state-level lock (e.g., a "nonce_lock"
// state key with optimistic concurrency).
// Source: modules/state-processing/transactions.go (sequential tx
// dispatch verified by W3-TSS implementation pass).
func NonceAdvance(ps *PendingSpend, by uint64) bool {
	if ps == nil {
		return false
	}
	currentNonce := GetConfirmedNonce()
	if currentNonce != ps.Nonce {
		return false
	}
	// Re-read PendingSpend by nonce; if a concurrent path already deleted
	// it, treat as "another path advanced first" and become a no-op.
	if GetPendingSpend(currentNonce) == nil {
		return false
	}
	SetConfirmedNonce(currentNonce + by)
	return true
}

func splitPipe(s string) []string {
	result := make([]string, 0, 6)
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '|' {
			result = append(result, s[start:i])
			start = i + 1
		}
	}
	result = append(result, s[start:])
	return result
}

// ---- RP-11: the L2 withdrawal queue ----

// InFlightWithdrawals is how many withdrawals hold a vault nonce (signed, sent
// or not, unconfirmed): the pending nonce minus the confirmed nonce.
func InFlightWithdrawals() uint64 {
	p, c := GetPendingNonce(), GetConfirmedNonce()
	if p < c {
		return 0
	}
	return p - c
}

func queueCounter(key string) uint64 {
	data := sdk.StateGetObject(key)
	if data == nil {
		return 0
	}
	n, _ := strconv.ParseUint(*data, 10, 64)
	return n
}

// QueueBounds returns [head, tail): seqs below head are gone; seqs in the
// range may be queued or already removed (cancelled, issued out of order).
func QueueBounds() (uint64, uint64) {
	return queueCounter(constants.WithdrawQueueHeadKey), queueCounter(constants.WithdrawQueueTailKey)
}

// QueueLen is an upper bound on the queued entries (tail - head).
func QueueLen() uint64 {
	h, t := QueueBounds()
	if t < h {
		return 0
	}
	return t - h
}

// HasQueuedOrPendingWithdrawal reports any withdrawal in flight or queued.
func HasQueuedOrPendingWithdrawal() bool {
	return HasPendingWithdrawal() || QueueLen() > 0
}

func queueKey(seq uint64) string {
	return constants.WithdrawQueuePrefix + strconv.FormatUint(seq, 10)
}

// Enqueue stores q at the tail and returns its seq.
func Enqueue(q QueuedWithdrawal) uint64 {
	if QueueLen() == 0 {
		resetQueuedDebits()
	}
	_, tail := QueueBounds()
	q.Seq = tail
	b, err := json.Marshal(q)
	if err != nil {
		sdk.Revert("queued withdrawal marshal failed", "enqueue")
	}
	counted := queuedDebitCounts(tail)
	sdk.StateSetObject(queueKey(tail), string(b))
	sdk.StateSetObject(constants.WithdrawQueueTailKey, strconv.FormatUint(tail+1, 10))
	if counted {
		addCounter(constants.QueuedLiveKey, 1)
		if q.Debit != nil {
			addQueuedDebit(q.Asset, q.Debit)
		}
	}
	addCounter(constants.QueuedPerAccountPrefix+q.refundAccount(), 1)
	return tail
}

// QueuedLive is the number of queued entries (A12): exact once the
// queued-debit counters are, before that (a queue left from before the
// counters, being recounted) tail-head, which also counts removed slots.
func QueuedLive() uint64 {
	if QueueLen() == 0 {
		return 0
	}
	if queuedDebitExact() {
		return queueCounter(constants.QueuedLiveKey)
	}
	return QueueLen()
}

// queuedBy is how many entries account has queued since the counters existed.
func queuedBy(account string) uint64 {
	return queueCounter(constants.QueuedPerAccountPrefix + account)
}

// addCounter moves a non-negative counter by delta; it stops at 0 (an entry
// queued before the counter existed is not in it) and is deleted there.
func addCounter(key string, delta int64) {
	n := queueCounter(key)
	switch {
	case delta < 0 && uint64(-delta) >= n:
		sdk.StateDeleteObject(key)
		return
	case delta < 0:
		n -= uint64(-delta)
	default:
		n += uint64(delta)
	}
	sdk.StateSetObject(key, strconv.FormatUint(n, 10))
}

// A01: the queued withdrawals' debits per asset. They were taken out of the
// custody (TrackWithdrawal) when requested, but the funds are still at the
// vault until the withdrawal is issued, so a rotation books them to the
// retiring generation (retireActiveGeneration).

func queuedDebitKey(asset string) string { return constants.QueuedDebitPrefix + asset }

// QueuedDebit is the sum of the queued withdrawals' debits in asset.
func QueuedDebit(asset string) *big.Int {
	if QueueLen() == 0 {
		return new(big.Int)
	}
	if s := sdk.StateGetObject(queuedDebitKey(asset)); s != nil {
		return parseAmount(*s)
	}
	return new(big.Int)
}

// queuedDebitExact reports whether the counters cover every queued entry: they
// have been kept since the queue was last empty, or a recount has finished.
func queuedDebitExact() bool {
	if QueueLen() == 0 {
		return true
	}
	m := sdk.StateGetObject(constants.QueuedDebitExactKey)
	return m != nil && *m == "1"
}

// queuedDebitRecount returns a running recount's cursor and the tail when it
// started.
func queuedDebitRecount() (cursor, end uint64, ok bool) {
	s := sdk.StateGetObject(constants.QueuedDebitRecountKey)
	if s == nil {
		return 0, 0, false
	}
	parts := splitPipe(*s)
	if len(parts) != 2 {
		return 0, 0, false
	}
	c, err1 := strconv.ParseUint(parts[0], 10, 64)
	e, err2 := strconv.ParseUint(parts[1], 10, 64)
	return c, e, err1 == nil && err2 == nil
}

// queuedDebitCounts reports whether entry seq's debit is in the counters: all
// are once exact; during a recount, those the walk has passed and those
// queued after it started.
func queuedDebitCounts(seq uint64) bool {
	if queuedDebitExact() {
		return true
	}
	cursor, end, ok := queuedDebitRecount()
	return ok && (seq < cursor || seq >= end)
}

// StepQueuedDebitRecount makes the counters exact for a queue left from before
// they existed: each call walks at most MaxQueueWalk entries (a bounded cost)
// and the counters are exact once the walk reaches the tail the recount started
// at. Entries queued or removed meanwhile keep the counters right (Enqueue,
// RemoveQueued). It reports whether the counters are exact.
func StepQueuedDebitRecount() bool {
	if queuedDebitExact() {
		return true
	}
	cursor, end, ok := queuedDebitRecount()
	if !ok {
		for _, a := range vaultAssets() {
			sdk.StateDeleteObject(queuedDebitKey(a))
		}
		sdk.StateDeleteObject(constants.QueuedLiveKey)
		cursor, end = QueueBounds()
	}
	for n := uint64(0); cursor < end && n < constants.MaxQueueWalk; n++ {
		if q := GetQueued(cursor); q != nil {
			addCounter(constants.QueuedLiveKey, 1)
			if q.Debit != nil {
				addQueuedDebit(q.Asset, q.Debit)
			}
		}
		cursor++
	}
	if cursor >= end {
		sdk.StateDeleteObject(constants.QueuedDebitRecountKey)
		sdk.StateSetObject(constants.QueuedDebitExactKey, "1")
		return true
	}
	sdk.StateSetObject(constants.QueuedDebitRecountKey, strconv.FormatUint(cursor, 10)+"|"+strconv.FormatUint(end, 10))
	return false
}

func addQueuedDebit(asset string, delta *big.Int) {
	v := new(big.Int).Add(QueuedDebit(asset), delta)
	if v.Sign() < 0 {
		sdk.Abort("queued debit underflow: " + asset)
	}
	if v.Sign() == 0 {
		sdk.StateDeleteObject(queuedDebitKey(asset))
		return
	}
	sdk.StateSetObject(queuedDebitKey(asset), v.String())
}

// resetQueuedDebits zeroes the counters of an empty queue and marks them exact.
func resetQueuedDebits() {
	for _, a := range vaultAssets() {
		sdk.StateDeleteObject(queuedDebitKey(a))
	}
	sdk.StateDeleteObject(constants.QueuedLiveKey)
	sdk.StateSetObject(constants.QueuedDebitExactKey, "1")
}

func GetQueued(seq uint64) *QueuedWithdrawal {
	data := sdk.StateGetObject(queueKey(seq))
	if data == nil || *data == "" {
		return nil
	}
	var q QueuedWithdrawal
	if err := json.Unmarshal([]byte(*data), &q); err != nil {
		return nil
	}
	return &q
}

// RemoveQueued deletes entry seq (q, as the caller read it) and advances the
// head past removed entries.
func RemoveQueued(seq uint64, q *QueuedWithdrawal) {
	counted := queuedDebitCounts(seq)
	sdk.StateDeleteObject(queueKey(seq))
	if q != nil {
		if counted {
			addCounter(constants.QueuedLiveKey, -1)
			if q.Debit != nil {
				addQueuedDebit(q.Asset, new(big.Int).Neg(q.Debit))
			}
		}
		addCounter(constants.QueuedPerAccountPrefix+q.refundAccount(), -1)
	}
	advanceQueueHead()
}

// advanceQueueHead moves the head past removed entries, at most
// MaxQueueWalk of them per call. Entries behind a waiting head can be issued or
// cancelled first, leaving gaps; walking all of them at once (up to
// MaxQueuedWithdrawals reads) could push a call past its caller's rc_limit,
// and the call that issues or cancels the head must not fail. Each later
// removal or drain walks on.
func advanceQueueHead() {
	head, tail := QueueBounds()
	start := head
	for n := uint64(0); head < tail && n < constants.MaxQueueWalk && GetQueued(head) == nil; n++ {
		head++
	}
	if head != start {
		sdk.StateSetObject(constants.WithdrawQueueHeadKey, strconv.FormatUint(head, 10))
	}
	if head >= tail {
		resetQueuedDebits()
	}
}

// noteSigned records an unsigned tx the bridge is about to have signed at
// ps's nonce: it raises ps.SignedMaxFee / SignedMaxGas to cover it. Called
// wherever ps.UnsignedTxHex is set, so every signed version is covered.
// Tracking starts only at a spend's FIRST signing (first = true, the queue): a
// spend first signed before this code has no record of its original version,
// so a later replacement or roll must not start one (the original could still
// mine above it and read as a theft); it stays unchecked.
func noteSigned(ps *PendingSpend, unsigned []byte, first bool) {
	if !first && ps.SignedMaxFee == nil {
		return
	}
	tx, err := parseUnsignedGas(unsigned)
	if err != nil {
		return
	}
	fee := new(big.Int).Mul(new(big.Int).SetUint64(tx.gas), new(big.Int).SetUint64(tx.feeCap))
	if ps.SignedMaxFee == nil || fee.Cmp(ps.SignedMaxFee) > 0 {
		ps.SignedMaxFee = fee
	}
	if tx.gas > ps.SignedMaxGas {
		ps.SignedMaxGas = tx.gas
	}
}

type unsignedGas struct{ gas, feeCap uint64 }

// parseUnsignedGas reads the gas limit and fee cap of an unsigned EIP-1559 tx
// as the bridge builds it: 0x02 || rlp([chainId, nonce, tip, feeCap, gas, ...]).
func parseUnsignedGas(unsigned []byte) (unsignedGas, error) {
	if len(unsigned) < 2 || unsigned[0] != 2 {
		return unsignedGas{}, errors.New("not an EIP-1559 unsigned tx")
	}
	items, err := rlp.DecodeList(unsigned[1:])
	if err != nil || len(items) < 5 {
		return unsignedGas{}, errors.New("unsigned tx: bad RLP")
	}
	feeCap, err1 := items[3].AsUint64Checked()
	gas, err2 := items[4].AsUint64Checked()
	if err1 != nil || err2 != nil {
		return unsignedGas{}, errors.New("unsigned tx: bad gas fields")
	}
	return unsignedGas{gas: gas, feeCap: feeCap}, nil
}

// gasSubstitution reports a vault-signed tx at ps's nonce whose gas terms no
// version the bridge signed allowed (EVM-THEFT-FEE-SUBSTITUTION-BLIND-1): not
// EIP-1559, an access list / authorization list / blob, a higher gas limit,
// or a higher possible fee (gas x fee cap) than the dearest signed version. A
// copy with the same to/value/data but a huge tip burned vault ETH as gas and
// was accepted. Every version the bridge signs satisfies this by construction
// (the bounds are maxima over all of them), so an honest signer never trips
// it. A spend signed before the fields existed is not checked here.
func gasSubstitution(ps *PendingSpend, tx *ParsedTx) error {
	if ps.SignedMaxFee == nil {
		return nil
	}
	if tx.Type != 2 {
		return ce.NewContractError(ce.ErrTransaction, "tx type "+strconv.Itoa(int(tx.Type))+" is not the EIP-1559 tx the bridge signed")
	}
	if tx.ExtraLists {
		return ce.NewContractError(ce.ErrTransaction, "tx carries an access list, authorization list or blob the bridge never signs")
	}
	if tx.Gas > ps.SignedMaxGas {
		return ce.NewContractError(ce.ErrTransaction, "tx gas limit above every version the bridge signed")
	}
	fee := new(big.Int).Mul(new(big.Int).SetUint64(tx.Gas), new(big.Int).SetUint64(tx.GasFeeCap))
	if fee.Cmp(ps.SignedMaxFee) > 0 {
		return ce.NewContractError(ce.ErrTransaction, "tx can burn "+fee.String()+" wei of gas, above the "+ps.SignedMaxFee.String()+" the bridge signed")
	}
	return nil
}
