package mapping

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"evm-mapping-contract/contract/abi"
	"evm-mapping-contract/contract/blocklist"
	"evm-mapping-contract/contract/constants"
	ce "evm-mapping-contract/contract/contracterrors"
	"evm-mapping-contract/contract/crypto"
	"evm-mapping-contract/contract/mpt"
	"evm-mapping-contract/contract/rlp"
	"evm-mapping-contract/sdk"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// IsWhitelistedRelayer — W4 Cluster C CRIT #8 native-ETH frontrun mitigation
// (PARTIAL-CLOSES-AND-DEFERRALS.md item #1, v1 scope): native ETH path
// requires the caller to be a registered relayer.
func IsWhitelistedRelayer(account string) bool {
	if account == "" {
		return false
	}
	data := sdk.StateGetObject(constants.RelayerRegistryPrefix + crypto.CanonicalIdentity(account))
	return data != nil && *data == "1"
}

// SetRelayer / UnsetRelayer write / delete the per-relayer state entry.
// Called from the propose/execute dispatchAdmin switch in main.go after
// the operational-class timelock elapses.
func SetRelayer(account string) {
	sdk.StateSetObject(constants.RelayerRegistryPrefix+crypto.CanonicalIdentity(account), "1")
}

func UnsetRelayer(account string) {
	sdk.StateDeleteObject(constants.RelayerRegistryPrefix + crypto.CanonicalIdentity(account))
}

// AssertNotPaused — exported so main.go dispatchAdmin can gate every
// migrated handler with this BEFORE business logic, per W1 §D-C-9.
func AssertNotPaused() error {
	if isPaused() {
		return ce.NewContractError(ce.ErrInitialization, "contract is paused")
	}
	return nil
}

// HandleMap — W4 Cluster B CRIT #6 Sites 1+2+3+10 + W4 Cluster C CRIT #8:
// chainId threaded in for wrong-chain reject; native ETH path now also
// gated by relayer whitelist (ERC-20 stays permissionless because the
// Transfer-log proof binds depositor cryptographically).
func HandleMap(params *MapParams, vaultAddress [20]byte, chainId uint64) error {
	if err := handleMap(params, vaultAddress, chainId); err != nil {
		return err
	}
	// C2: a custody proof must be at least as new as every credited deposit.
	noteCreditedDeposit(params.TxData.BlockHeight)
	return nil
}

func handleMap(params *MapParams, vaultAddress [20]byte, chainId uint64) error {
	if isPaused() {
		return ce.NewContractError(ce.ErrIntent, "contract is paused")
	}
	// A swap runs inside this call. A posting key, or contracts in between (the call
	// depth), made it fail and turned it into a refund.
	if env := sdk.GetEnv(); env.Caller.String() != env.Sender.Address.String() || checkAuth(env) != nil {
		return ce.NewContractError(ce.ErrNoPermission, "map is called directly, with the caller's active key")
	}
	targets := newDepositTargets(vaultAddress)
	if len(targets.gens) == 0 {
		return ce.NewContractError(ce.ErrInitialization, "vault address not configured")
	}

	req := &params.TxData
	targets.l1 = req.BlockHeight

	switch req.DepositType {
	case "eth":
		// RP-8: mapping a native ETH deposit is permissionless, like ERC-20.
		// The CRIT #8 relayer whitelist guarded relayer-supplied routing; that
		// channel is gone (review6 follow-up below): the credited identity,
		// amount and instructions all come from the PROVEN, depositor-signed
		// L1 tx, and the observed list stops a replay. What a mapper still
		// chooses is only WHEN the map lands, which matters for a swap, so
		// routeDeposit honours a swap only with the depositor's
		// min_amount_out. Anyone can now map a stuck deposit; no single
		// relayer is a liveness dependency.
		// W4 Cluster B CRIT #6 Site 1: chainId passed in so VerifyETHDeposit
		// can reject wrong-chain txs before any state mutation. calldata is the
		// PROVEN L1 tx data field — the depositor-signed routing-intent channel.
		sender, amountBytes, calldata, txHash, err := VerifyETHDeposit(req, targets.isVault, chainId)
		if err != nil {
			return err
		}
		mark := targets.heldMark(req.BlockHeight, txHash, uint16(req.TxIndex))
		if err := targets.refuse(sender); err != nil && mark == 0 {
			return err
		}

		amount := new(big.Int).SetBytes(amountBytes)
		if amount.Sign() <= 0 {
			return ce.NewContractError(ce.ErrInput, "deposit amount must be positive")
		}
		if err := checkMinDeposit(constants.NativeAsset, amount, constants.MinETHDeposit); err != nil {
			return err
		}

		// review6 follow-up: native-ETH routing intent is read from the PROVEN
		// L1 calldata (parsedTx.Data), which the depositor signed over — NOT
		// from params.Instructions, which the relayer supplies and could forge.
		// Empty calldata => no instructions => owed home to the sender, never
		// credited (EXPLICIT-1, routeDeposit).
		instructions := parseCalldataInstructions(calldata)

		// to_reserve: the depositor directs the WHOLE deposit into the gas
		// reserve (proof-backed reserve funding). No user credit; Active and the
		// reserve grow together, preserving Active == User + Fee + reserve — the
		// trust-minimized replacement for a bare setGasReserve write.
		if hasToReserveInstruction(instructions) {
			addGasReserve(amount)
			TrackDeposit("eth", new(big.Int), amount)
			targets.book("eth", amount)
			MarkObserved(req.BlockHeight, txHash, uint16(req.TxIndex))
			return nil
		}
		if mark > 0 {
			if err := targets.takeHeld(mark, req, txHash, uint16(req.TxIndex), "eth", amount); err != nil {
				return err
			}
		} else if targets.holdLate(req, txHash, uint16(req.TxIndex), sender, "eth", amount) {
			return nil
		}

		// DEPOSIT-PROOFFEE-1: the deposit's proof is paid out of it, before
		// routing, so the credit, a swap or the owed-home hold all work on the
		// net amount. Supply below keeps the gross amount (the fee is a Magi
		// balance). No gas-reserve tax: to_reserve top-ups fund the reserve.
		credit := takeDepositProofFee("eth", amount)

		// MAP-CEI-1: lock the observed slot before routeDeposit calls the DEX
		// router, so a contract on the router's path that calls map again with
		// this deposit finds it processed (it was credited twice). CRIT #8
		// still holds: nothing below can return an error, and an abort reverts
		// the slot with everything else.
		MarkObserved(req.BlockHeight, txHash, uint16(req.TxIndex))

		// Honor the depositor-signed instructions: deposit_to redirect, or a
		// swap_to/asset_out DEX swap. routeDeposit returns the L2 destination,
		// or "" when it dispatched the swap (which already credited the funds).
		dest, held := routeDeposit(sender, instructions, "eth", credit, chainId)
		if dest != "" {
			if held {
				// EXPLICIT-1: owed home and already held by routeDeposit; never a credit.
				logDepositRefund(dest, sender, credit, "eth", req.BlockHeight, uint64(req.TxIndex), refundReason(instructions))
			} else {
				IncBalance(dest, "eth", credit)
				logDepositCredit(dest, sender, credit, "eth", req.BlockHeight, uint64(req.TxIndex))
			}
		}
		if mark == 0 { // else counted and booked when it was held
			TrackDeposit("eth", amount, new(big.Int))
			targets.book("eth", amount)
		}
		return nil

	case "erc20":
		tokenAddr, err := crypto.HexToAddress(req.TokenAddress)
		if err != nil {
			return ce.Prepend(err, "token address")
		}

		// W4 Cluster B CRIT #6 Site 10: token registry keyed by (chainId, addr).
		tokenInfo := getTokenInfo(chainId, tokenAddr)
		if tokenInfo == nil {
			return ErrInvalidToken
		}

		// W4 Cluster B CRIT #6 Site 2: chainId threaded so VerifyERC20Deposit
		// can read the stored header's chainId and cross-check.
		sender, amountBytes, txHash, err := VerifyERC20Deposit(req, targets.isVault, tokenAddr, chainId)
		if err != nil {
			return err
		}
		mark := targets.heldMark(req.BlockHeight, txHash, uint16(req.LogIndex))
		if err := targets.refuse(sender); err != nil && mark == 0 {
			return err
		}

		amount := new(big.Int).SetBytes(amountBytes)
		if amount.Sign() <= 0 {
			return ce.NewContractError(ce.ErrArithmetic, "deposit amount invalid")
		}
		if err := checkMinDeposit(tokenInfo.Symbol, amount, tokenInfo.MinDeposit()); err != nil && mark == 0 {
			return err
		}
		if mark > 0 {
			if err := targets.takeHeld(mark, req, txHash, uint16(req.LogIndex), tokenInfo.Symbol, amount); err != nil {
				return err
			}
		} else if targets.holdLate(req, txHash, uint16(req.LogIndex), sender, tokenInfo.Symbol, amount) {
			return nil
		}

		// review6 follow-up: a standard ERC-20 transfer exposes no
		// depositor-signed intent channel (the bridge proves a fixed-schema
		// Transfer event, not the depositor's calldata), so relayer-supplied
		// instructions are untrusted and ignored here. Token deposits that carry
		// instructions go through MagiDeposit.depositToken (deposit_contract.go).
		// EXPLICIT-1 (owner 12-02, THORChain): with no instruction a plain token
		// transfer (a CEX withdrawal looks like this) is credited to nobody: it
		// is held and owed home, and the bot's keeper sends it back to the
		// address on Ethereum.
		// DEPOSIT-PROOFFEE-1: the deposit's proof is paid out of it; the hold
		// is the net amount (its send home pays the withdrawal fee again).
		owedTo := crypto.AddressToDID(sender)
		net := takeDepositProofFee(tokenInfo.Symbol, amount)
		holdOwedHome(owedTo, tokenInfo.Symbol, net)
		logDepositRefund(owedTo, sender, net, tokenInfo.Symbol, req.BlockHeight, uint64(req.TxIndex), "noinstr")
		if mark == 0 { // else counted and booked when it was held
			TrackDeposit(tokenInfo.Symbol, amount, new(big.Int))
			targets.book(tokenInfo.Symbol, amount)
		}
		// CRIT #8 / W4 Cluster A + CRIT #14 logIndex: lock observed slot
		// only after routing + credit succeed.
		MarkObserved(req.BlockHeight, txHash, uint16(req.LogIndex))
		return nil

	case "contract":
		return handleContractDeposit(req, targets, chainId)

	default:
		return ce.NewContractError(ce.ErrInput, "deposit_type must be 'eth', 'erc20' or 'contract'")
	}
}

// checkMinDeposit refuses a deposit below its asset's floor (DUST-1): it is
// not credited and stays in the vault.
func checkMinDeposit(asset string, amount *big.Int, min int64) error {
	if amount.Cmp(big.NewInt(min)) < 0 {
		return ce.NewContractError(ce.ErrInput, "deposit of "+amount.String()+" "+asset+
			" is below the minimum "+strconv.FormatInt(min, 10)+": not credited")
	}
	return nil
}

func HandleUnmapETH(params *TransferParams, vaultAddress [20]byte, chainId uint64) (string, error) {
	return unmapETH(params, vaultAddress, chainId, "", false)
}

// unmapETH is HandleUnmapETH. home is set only by HandleSendHome: the debited account is
// then that Ethereum address's own account (not the caller), the destination its
// own address, and the amount at most what was recorded as refundable.
// owedHome: the sendHome of what a swap owes home (a payout).
func unmapETH(params *TransferParams, vaultAddress [20]byte, chainId uint64, home string, owedHome bool) (string, error) {
	if isPaused() {
		return "", ce.NewContractError(ce.ErrIntent, "contract is paused")
	}
	env := sdk.GetEnv()
	if err := checkAuth(env); err != nil {
		return "", err
	}
	caller := env.Caller.String()
	if home != "" {
		caller = home
	}

	amount, ok := new(big.Int).SetString(params.Amount, 10)
	if !ok || amount.Sign() <= 0 {
		return "", ce.NewContractError(ce.ErrInput, "invalid amount")
	}
	// An owed refund goes home whatever its size, once it pays its own fees
	// (THORChain's refund rule): the minimum is for withdrawals people make.
	if amount.Cmp(big.NewInt(constants.MinETHWithdrawal)) < 0 && !owedHome && home != constants.PayoutReturnHoldAccount {
		return "", ce.NewContractError(ce.ErrIntent, "below minimum ETH withdrawal")
	}
	toAddr, err := crypto.HexToAddress(params.To)
	if err != nil {
		return "", ce.Prepend(err, "'to' address")
	}
	// review2 #44: the zero address parses as a valid [20]byte; a
	// TSS-signed withdrawal to 0x000…0 burns the funds irrecoverably.
	if toAddr == ([20]byte{}) {
		return "", ce.NewContractError(ce.ErrInput, "refusing withdrawal to zero address")
	}
	if err := refuseVaultDestination(toAddr, vaultAddress, false); err != nil {
		return "", err
	}
	if err := checkRefundTo(caller, params.RefundTo); err != nil {
		return "", err
	}
	gas, err := ethGasLimit(params.GasLimit)
	if err == nil && params.GasLimit > constants.MaxPayoutGasLimit && isPayout(env, home, owedHome) {
		err = ce.NewContractError(ce.ErrInput, "a payout's gas_limit must be at most "+strconv.FormatUint(constants.MaxPayoutGasLimit, 10))
	}
	if err != nil {
		return "", err
	}
	feeCap, err := ethFeeCap(params.MaxFee, gas)
	if err != nil {
		return "", err
	}
	payout := isPayout(env, home, owedHome)
	returnMin, err := checkReturnAsset(payout && (home == "" || home == constants.PayoutReturnHoldAccount), params.RefundTo, params.ReturnAsset, params.ReturnMin)
	if err != nil {
		return "", err
	}
	var authorized *big.Int
	exactOnTop := false
	if payout {
		// A payout pays payoutETHFee when it is issued (now, or later from the
		// queue), within the caller's max_fee, which stays its only limit. A fee
		// on top keeps the default cap set aside (a contract is never charged
		// later, so an exact fee would leave it waiting out any rise); a netted
		// fee (the router's, sendHome's) only needs the amount to cover it.
		if params.MaxFee != "" {
			authorized = new(big.Int).Set(feeCap)
		}
		if fee := payoutETHFee(gas, vaultAddress); fee != nil {
			if fee.Cmp(feeCap) > 0 {
				return "", ce.NewContractError(ce.ErrInput, "fee exceeds max_fee")
			}
			if params.DeductFee || QueueLen() == 0 {
				feeCap = fee // issued in this call at this price: nothing left over
				exactOnTop = !params.DeductFee
			}
		}
	} else {
		if err := failFastOverCap(gas, feeCap); err != nil {
			return "", err
		}
		// Expected to issue in this call: set aside the exact fee, so issue refunds
		// nothing. EVM-QCAP-1: if it is queued after all (A01: the new generation
		// cannot pay it yet), what the caller authorized stays its limit (MaxFee)
		// and a fee that rises while it waits is charged at issue (issueQueued).
		// Stored only when the fee was narrowed: otherwise FeeCap is the limit.
		if fee := immediateETHFee(gas, vaultAddress); fee != nil && fee.Cmp(feeCap) < 0 {
			authorized, feeCap = feeCap, fee
		}
	}
	// The fee is priced when the withdrawal is issued (RP-11); the caller
	// authorizes up to feeCap and gets the unused part back at issue.
	//   fee on top:   debit = amount + feeCap, L1 value = amount
	//   DeductFee:    debit = amount,          L1 value = amount - fee
	// RP-4: no gas-reserve floor here. The caller pays this transfer's gas;
	// the reserve is not touched, so it must not gate ETH withdrawals.
	userDebit := new(big.Int).Set(amount)
	if params.DeductFee {
		if amount.Cmp(feeCap) <= 0 {
			return "", ce.NewContractError(ce.ErrIntent, "amount does not cover the L1 fee cap")
		}
	} else {
		userDebit.Add(amount, feeCap)
	}
	proofFee := ProofFee(constants.NativeAsset)
	if GetBalance(caller, constants.NativeAsset).Cmp(new(big.Int).Add(userDebit, proofFee)) < 0 {
		return "", ce.NewContractError(ce.ErrBalance, "insufficient balance")
	}
	if !DecBalance(caller, constants.NativeAsset, userDebit) {
		return "", ce.NewContractError(ce.ErrBalance, "insufficient balance")
	}
	if err := chargeWithdrawalProofFee(caller, constants.NativeAsset, proofFee); err != nil {
		return "", err
	}
	// Custody and user supply shrink by the full debit now; the unused fee
	// authorization is booked back at issue, a cancel books back all of it.
	TrackWithdrawal(constants.NativeAsset, userDebit)
	status, err := submitWithdrawal(QueuedWithdrawal{
		From:        caller,
		To:          params.To,
		Asset:       constants.NativeAsset,
		Amount:      amount,
		Debit:       userDebit,
		FeeCap:      feeCap,
		MaxFee:      authorized,
		ChargeRise:  authorized != nil && home == "" && isOwnDirectWithdrawal(env, caller),
		DeductFee:   params.DeductFee,
		GasLimit:    gas,
		RefundTo:    params.RefundTo,
		Payout:      payout,
		ReturnAsset: params.ReturnAsset,
		ReturnMin:   returnMin,
	}, vaultAddress, chainId)
	// A payout with its fee on top set aside exactly this block's fee: queued,
	// one wei of rise would send it back. Refused instead (nothing is charged);
	// the caller sends it again.
	if err == nil && exactOnTop && strings.HasPrefix(status, "queued:") {
		return "", ce.NewContractError(ce.ErrIntent, "the bridge cannot send this payout now; try again shortly")
	}
	return status, err
}

// isOwnDirectWithdrawal reports whether the debited account is the caller and
// the caller is the transaction's own signer (not a contract call). Parity
// with the BTC mapping contract's isOwnDirectWithdrawal (unmap_queue.go): only
// such a withdrawal may be charged later, at issue (EVM-QCAP-1).
func isOwnDirectWithdrawal(env sdk.Env, from string) bool {
	caller := env.Caller.String()
	return from == caller && caller == env.Sender.Address.String()
}

// checkRefundTo admits a withdrawal's refund_to: only a contract caller may
// name one (an account is its own refund address, and letting it name others
// would let it spread past its queued-withdrawal cap), and it must be a Magi
// identity, as a recipient.
func checkRefundTo(caller, refundTo string) error {
	if refundTo == "" {
		return nil
	}
	// A held return paid out on Ethereum (releasePayoutReturn with to) keeps
	// its sender as refund_to, as the router's payout did.
	if !strings.HasPrefix(caller, "contract:") && caller != constants.PayoutReturnHoldAccount && caller != constants.OwedHomeHoldAccount {
		return ce.NewContractError(ce.ErrInput, "refund_to is for a contract withdrawing on a user's behalf")
	}
	return requireValidRecipient(refundTo)
}

// checkReturnAsset admits a payout's return_asset and its floor return_min: a
// contract's withdrawal for a user who paid from Hive (refund_to a hive:
// account), HIVE or HBD, with a positive floor (a swap back without one could
// be sandwiched).
func checkReturnAsset(contractPayout bool, refundTo, returnAsset, returnMin string) (*big.Int, error) {
	if returnAsset == "" {
		if returnMin != "" {
			return nil, ce.NewContractError(ce.ErrInput, "return_min needs return_asset")
		}
		return nil, nil
	}
	if !contractPayout {
		return nil, ce.NewContractError(ce.ErrInput, "return_asset is for a contract's withdrawal with a hive: refund_to")
	}
	switch {
	case strings.HasPrefix(refundTo, "hive:"):
		if returnAsset != "hive" && returnAsset != "hbd" {
			return nil, ce.NewContractError(ce.ErrInput, "return_asset must be hive or hbd")
		}
	case sdk.VerifyAddress(refundTo) == "user:btc":
		// SENDER-REFUND-1: a swap paid with Bitcoin goes back as BTC to its
		// sender's Bitcoin address.
		if returnAsset != "btc" {
			return nil, ce.NewContractError(ce.ErrInput, "return_asset for a Bitcoin refund_to must be btc")
		}
	default:
		return nil, ce.NewContractError(ce.ErrInput, "return_asset is for a contract's withdrawal with a hive: refund_to")
	}
	min, ok := new(big.Int).SetString(returnMin, 10)
	if !ok || min.Sign() <= 0 {
		return nil, ce.NewContractError(ce.ErrInput, "return_asset needs a positive return_min")
	}
	return min, nil
}

// errTokenGasLimit refuses gas_limit on a token withdrawal: its gas is paid
// from the shared reserve, so it is the token's registered limit (USDC-GAS-1).
var errTokenGasLimit = ce.NewContractError(ce.ErrInput, "gas_limit applies to ETH withdrawals; a token's L1 gas limit is set when it is registered")

// ethGasLimit is an ETH unmap's L1 gas limit (GLAM-1): the caller's gas_limit,
// else the owner-set default, else ETHTransferGas.
func ethGasLimit(requested uint64) (uint64, error) {
	if requested == 0 {
		return defaultETHGasLimit(), nil
	}
	if requested < constants.ETHTransferGas || requested > constants.MaxETHGasLimit {
		return 0, ce.NewContractError(ce.ErrInput, "gas_limit must be between "+
			strconv.FormatUint(constants.ETHTransferGas, 10)+" and "+strconv.FormatUint(constants.MaxETHGasLimit, 10))
	}
	return requested, nil
}

// defaultETHGasLimit is the owner-set ETH withdrawal gas limit (setETHGasLimit),
// else ETHTransferGas.
func defaultETHGasLimit() uint64 {
	if v := sdk.StateGetObject(constants.ETHGasLimitKey); v != nil && *v != "" {
		if g, err := strconv.ParseUint(*v, 10, 64); err == nil && g >= constants.ETHTransferGas && g <= constants.MaxETHGasLimit {
			return g
		}
	}
	return constants.ETHTransferGas
}

// SetETHGasLimit sets the default ETH withdrawal gas limit (main.go validates).
func SetETHGasLimit(gas uint64) {
	sdk.StateSetObject(constants.ETHGasLimitKey, strconv.FormatUint(gas, 10))
}

// ethFeeCap is the ETH fee authorization for an unmap: the caller's max_fee,
// else defaultETHFeeCap at its gas limit. HIGH #40: a negative max_fee is
// refused, and so is 0, which could never pay an L1 fee and would only park
// the withdrawal.
func ethFeeCap(maxFee string, gas uint64) (*big.Int, error) {
	if maxFee == "" {
		return defaultETHFeeCap(gas), nil
	}
	cap, ok := new(big.Int).SetString(maxFee, 10)
	if !ok {
		return nil, ce.NewContractError(ce.ErrInput, "invalid max_fee")
	}
	if cap.Sign() <= 0 {
		return nil, ce.NewContractError(ce.ErrInput, "max_fee must be positive")
	}
	return cap, nil
}

// failFastOverCap refuses a request whose fee cap is already below the fee at a
// FRESH price (HIGH #40: the caller learns now, instead of the withdrawal
// waiting in the queue). With no fresh price the check is left to issue time.
func failFastOverCap(gasUnits uint64, cap *big.Int) error {
	header, err := pricingHeader()
	if err != nil {
		return nil
	}
	if _, fee, ferr := signedGasFee(gasUnits, header.BaseFeePerGas); ferr == nil && fee.Cmp(cap) > 0 {
		return ce.NewContractError(ce.ErrInput, "fee exceeds max_fee")
	}
	return nil
}

// failFastOverTokenCap is failFastOverCap for an ERC-20 withdrawal, which is
// charged a transfer at the expected price (tokenWithdrawalGas).
func failFastOverTokenCap(registered uint64, cap *big.Int) error {
	header, err := pricingHeader()
	if err != nil {
		return nil
	}
	if fee := tokenWithdrawalGas(registered, header.BaseFeePerGas); fee != nil && fee.Cmp(cap) > 0 {
		return ce.NewContractError(ce.ErrInput, "fee exceeds max_fee")
	}
	return nil
}

// optionalMaxFee parses an ERC-20 caller's cap on the reserve-paid gas.
func optionalMaxFee(maxFee string) (*big.Int, error) {
	if maxFee == "" {
		return nil, nil
	}
	cap, ok := new(big.Int).SetString(maxFee, 10)
	if !ok {
		return nil, ce.NewContractError(ce.ErrInput, "invalid max_fee")
	}
	if cap.Sign() <= 0 {
		return nil, ce.NewContractError(ce.ErrInput, "max_fee must be positive")
	}
	return cap, nil
}

func HandleUnmapERC20(params *TransferParams, vaultAddress [20]byte, chainId uint64) (string, error) {
	return unmapERC20(params, vaultAddress, chainId, "", false)
}

// unmapERC20 is HandleUnmapERC20. home is set only by HandleSendHome: the debited account is
// then that Ethereum address's own account (not the caller), the destination its
// own address, and the amount at most what was recorded as refundable.
// owedHome: the sendHome of what a swap owes home (a payout).
func unmapERC20(params *TransferParams, vaultAddress [20]byte, chainId uint64, home string, owedHome bool) (string, error) {
	if isPaused() {
		return "", ce.NewContractError(ce.ErrIntent, "contract is paused")
	}
	env := sdk.GetEnv()
	if err := checkAuth(env); err != nil {
		return "", err
	}
	caller := env.Caller.String()
	if home != "" {
		caller = home
	}

	amount, ok := new(big.Int).SetString(params.Amount, 10)
	if !ok || amount.Sign() <= 0 {
		return "", ce.NewContractError(ce.ErrInput, "invalid amount")
	}
	if params.TokenAddress == "" {
		return "", ce.NewContractError(ce.ErrInput, "token_address required for ERC-20 withdrawal")
	}
	if params.GasLimit != 0 {
		return "", errTokenGasLimit
	}
	if err := checkRefundTo(caller, params.RefundTo); err != nil {
		return "", err
	}
	tokenAddr, err := crypto.HexToAddress(params.TokenAddress)
	if err != nil {
		return "", ce.Prepend(err, "token_address")
	}
	// W4 Cluster B CRIT #6 Site 10: token registry keyed by (chainId, addr).
	tokenInfo := getTokenInfo(chainId, tokenAddr)
	if tokenInfo == nil {
		return "", ErrInvalidToken
	}
	if amount.Cmp(big.NewInt(tokenInfo.MinWithdrawal)) < 0 && !owedHome && home != constants.PayoutReturnHoldAccount {
		return "", ce.NewContractError(ce.ErrIntent, "below minimum withdrawal for this token")
	}
	recipientAddr, err := crypto.HexToAddress(params.To)
	if err != nil {
		return "", ce.Prepend(err, "recipient address")
	}
	// review2 #44: refuse the zero address (TSS-signed burn).
	if recipientAddr == ([20]byte{}) {
		return "", ce.NewContractError(ce.ErrInput, "refusing withdrawal to zero address")
	}
	if err := refuseVaultDestination(recipientAddr, vaultAddress, true); err != nil {
		return "", err
	}
	if recipientAddr == tokenAddr {
		return "", errTokenDestination
	}
	// MED-83: the caller's cap on the reserve-paid gas, checked at issue.
	maxFee, err := optionalMaxFee(params.MaxFee)
	if err != nil {
		return "", err
	}
	payout := isPayout(env, home, owedHome)
	returnMin, err := checkReturnAsset(payout && (home == "" || home == constants.PayoutReturnHoldAccount), params.RefundTo, params.ReturnAsset, params.ReturnMin)
	if err != nil {
		return "", err
	}
	// A payout's gas is checked against max_fee when it is issued, in this call.
	if maxFee != nil && !payout {
		if err := failFastOverTokenCap(tokenInfo.GasLimit, maxFee); err != nil {
			return "", err
		}
	}
	proofFee := ProofFee(tokenInfo.Symbol)
	if GetBalance(caller, tokenInfo.Symbol).Cmp(new(big.Int).Add(amount, proofFee)) < 0 {
		return "", ce.NewContractError(ce.ErrBalance, "insufficient token balance")
	}
	if !DecBalance(caller, tokenInfo.Symbol, amount) {
		return "", ce.NewContractError(ce.ErrBalance, "insufficient token balance")
	}
	if err := chargeWithdrawalProofFee(caller, tokenInfo.Symbol, proofFee); err != nil {
		return "", err
	}
	// The gas comes from the shared ETH reserve at issue, priced then (RP-11);
	// the token supply is debited by the bare amount.
	TrackWithdrawal(tokenInfo.Symbol, amount)
	return submitWithdrawal(QueuedWithdrawal{
		From:         caller,
		To:           params.To,
		Asset:        tokenInfo.Symbol,
		TokenAddress: params.TokenAddress,
		Amount:       amount,
		Debit:        amount,
		RevertFee:    big.NewInt(tokenInfo.RevertFee),
		GasLimit:     tokenInfo.GasLimit,
		MaxFee:       maxFee,
		RefundTo:     params.RefundTo,
		Payout:       payout,
		ReturnAsset:  params.ReturnAsset,
		ReturnMin:    returnMin,
	}, vaultAddress, chainId)
}

// logUnmap emits the unmap event (A12). Parity with the BTC mapping contract's
// "unmap|..." / "fee|..." logs, which the indexer parses as pipe-delimited
// key=value fields: n the withdrawal nonce, f the debited account, t the L1
// recipient, a the asset, d the L2 debit, s the value sent on L1, g the L1 gas
// charged, gs who paid it (user: inside d; reserve: the gas reserve).
func logUnmap(ps PendingSpend, debited *big.Int, gasFromUser bool) {
	gasSource := "reserve"
	if gasFromUser {
		gasSource = "user"
	}
	gas := "0"
	if ps.GasCost != nil {
		gas = ps.GasCost.String()
	}
	sdk.Log("unmap|n=" + strconv.FormatUint(ps.Nonce, 10) + "|f=" + ps.From + "|t=" + ps.To + "|a=" + ps.Asset +
		"|d=" + debited.String() + "|s=" + ps.Amount.String() + "|g=" + gas + "|gs=" + gasSource)
}

// HandleConfirmSpend — W4 Cluster F D-F-3 (S-F-v17-2): vaultAddress
// parameter REMOVED. The handler reads ps.VaultAtQueue directly from
// the stored PendingSpend (snapshotted at queue time). A vault change (TSS
// key rotation) between unmap and confirmSpend no longer orphans the
// pending withdrawal —
// the TSS signature targeting the OLD vault still verifies against the
// OLD vault (HIGH #29 closure).
//
// W4 Cluster E CRIT #5 + HIGH #13 (D-E-1 + D-E-2): the request carries
// 4 intent fields verified BEFORE proof work (primary HIGH #13 gate).
//
// D8: not pause-gated, as the BTC mapping contract's confirmSpend settle. It
// records an L1 fact (the queued withdrawal mined; on a revert the value goes
// back to the withdrawer's L2 balance, which cannot leave while unmaps are
// paused) and authorizes no new spend. Gated, a pause outlasting the verifier's
// header retention pruned the mined withdrawal's header, after which nothing
// could confirm it or prove it dropped: every withdrawal stayed frozen.
// chargeResignGas books the L1 gas a replacement or a roll of ps can burn
// beyond what ps prepaid (A14): gas units at feeCap, less ps.GasCost. Only one
// transaction at the nonce mines, so the prepaid amount grows to the dearest
// version signed. It comes from the gas reserve, as ERC-20 withdrawal gas
// does, and from the books of a superseded generation that sent ps (A01).
//
// EVM-RESIGN-GASDEBT-DRIFT-1 (owner 12-08, option A): a version the reserve
// cannot cover in full is refused before anything is booked or signed, so
// the vault never burns ETH nobody booked (other users' ETH). The withdrawal
// keeps its current version and waits for lower gas or a to_reserve top-up,
// as the BTC contract refuses a fee-bump re-drive the free fee reserve cannot
// cover (utxo-mapping unmapping.go, HandleRedriveUnmap). Before, a shortfall
// was only logged (gasdebt) and the version was signed anyway.
func chargeResignGas(ps *PendingSpend, gasUnits, feeCap uint64) error {
	extra := resignExtra(ps, gasUnits, feeCap)
	prepaid := new(big.Int)
	if ps.GasCost != nil {
		prepaid.Set(ps.GasCost)
	}
	if reserve := getGasReserve(); extra.Cmp(reserve) > 0 {
		return ce.NewContractError(ce.ErrBalance, "the gas reserve holds "+reserve.String()+
			" wei, less than the "+extra.String()+" wei this re-signed version could burn beyond what the withdrawal prepaid: "+
			"it waits for lower gas or a to_reserve top-up (EVM-RESIGN-GASDEBT-DRIFT-1)")
	}
	noteSignedFee(ps, gasUnits, feeCap, false) // EVM-THEFT-FEE-SUBSTITUTION-BLIND-1
	if extra.Sign() <= 0 {
		return nil
	}
	deductGasReserve(extra)
	TrackReserveSpend(extra)
	if g, ok := SpendGen(ps); ok && g.Status != VaultStatusActive {
		addVaultBook(g.Generation, constants.NativeAsset, new(big.Int).Neg(minBig(extra, VaultBook(g.Generation, constants.NativeAsset))))
	}
	ps.GasCost = prepaid.Add(prepaid, extra)
	addSpendReserveExtra(ps.Nonce, extra) // EVM-FEE-1: the reserve's share of the prepaid gas
	return nil
}

// resignFees is the tip and fee cap a withdrawal is re-signed at with a gas
// limit of gasUnits (replaceWithdrawal, rollWithdrawal): 3 x base fee + 4 gwei,
// and at least 10% above both fees of the version signed last. A node that holds
// a transaction drops another one at the same nonce unless both fees are 10%
// higher (go-ethereum PriceBump), so a second re-sign at an unchanged base fee
// used to reach nobody; a sweep's re-drive already steps this way
// (redriveSweepAt).
//
// The 10% steps end where they stop helping: past MaxResignGasTip that
// transaction is not stuck on its fee, and with a gas reserve that cannot front
// the higher cap the re-sign must still be possible. Both then give the plain
// price, which reaches the nodes that do not hold the last version (it was never
// signed, or they dropped it).
func resignFees(ps *PendingSpend, gasUnits, baseFee uint64) (tip, feeCap uint64, err error) {
	tip = constants.ResignGasTip
	feeCap, _, err = safeGasFee(0, baseFee, constants.ResignBaseFeeMultiple, tip)
	if err != nil {
		return 0, 0, err
	}
	lastTip, lastCap := signedFees(ps)
	stepTip := max(tip, lastTip+lastTip/10+1)
	stepCap := max(feeCap, lastCap+lastCap/10+1)
	if stepTip > constants.MaxResignGasTip || stepCap <= lastCap || resignExtra(ps, gasUnits, stepCap).Cmp(getGasReserve()) > 0 {
		return tip, feeCap, nil
	}
	return stepTip, stepCap, nil
}

// resignExtra is what a version of gasUnits at feeCap can burn beyond what ps
// prepaid; negative when it prepaid more.
func resignExtra(ps *PendingSpend, gasUnits, feeCap uint64) *big.Int {
	extra := new(big.Int).Mul(new(big.Int).SetUint64(gasUnits), new(big.Int).SetUint64(feeCap))
	if ps.GasCost != nil {
		extra.Sub(extra, ps.GasCost)
	}
	return extra
}

// signedFees reads the tip and fee cap of the version of ps signed last, an
// unsigned EIP-1559 transaction the bridge built (0, 0 when unreadable).
func signedFees(ps *PendingSpend) (tip, feeCap uint64) {
	raw, err := hex.DecodeString(ps.UnsignedTxHex)
	if err != nil || len(raw) < 2 || raw[0] != 2 {
		return 0, 0
	}
	items, err := rlp.DecodeList(raw[1:])
	if err != nil || len(items) != 9 {
		return 0, 0
	}
	t, terr := items[2].AsUint64Checked()
	c, cerr := items[3].AsUint64Checked()
	if terr != nil || cerr != nil {
		return 0, 0
	}
	return t, c
}

// errRefundWhilePaused: A04, as THORChain's chain halt stops the value path. A
// refund credits balances on the strength of an L1 proof; while the bridge is
// paused (an incident, such as a suspect verifier) refunds wait for the
// unpause. Settling a paid withdrawal credits nothing and stays open.
var errRefundWhilePaused = ce.NewContractError(ce.ErrIntent, "contract is paused: a withdrawal refund waits for the unpause (A04)")

func HandleConfirmSpend(req *ConfirmSpendRequest, chainId uint64) error {
	confirmedNonce := GetConfirmedNonce()
	ps := GetPendingSpend(confirmedNonce)
	if ps == nil {
		return ce.NewContractError(ce.ErrIntent, "no pending spend at confirmed nonce")
	}

	// W4 Cluster E HIGH #13 entry-point intent binding (D-E-2 SERIOUS-1).
	// These 4 checks fire BEFORE any tx proof verification.
	if req.IntentNonce != confirmedNonce {
		return errors.New("intent fields do not match pending spend: nonce")
	}
	if req.IntentTo != ps.To {
		return errors.New("intent fields do not match pending spend: to")
	}
	intentAmt, iok := new(big.Int).SetString(req.IntentAmount, 10)
	if !iok || intentAmt.Cmp(ps.Amount) != 0 {
		return errors.New("intent fields do not match pending spend: amount")
	}
	if req.IntentAsset != ps.Asset {
		return errors.New("intent fields do not match pending spend: asset")
	}

	if req.BlockHeight <= ps.BlockHeight {
		return ce.NewContractError(ce.ErrIntent, "confirmation block must be after withdrawal block")
	}

	header := blocklist.GetHeader(req.BlockHeight)
	if header == nil {
		return ErrBlockNotFound
	}

	// --- Transaction proof: verify the tx matches the pending spend ---
	// EVM-T1: the tx is the proof's leaf, so it is not sent on its own.
	txProofBytes, err := base64.StdEncoding.DecodeString(req.TxProof)
	if err != nil {
		return ce.WrapContractError(ce.ErrInput, err, "tx_proof is not base64")
	}

	txProof := splitProofNodes(txProofBytes)
	txKey := rlp.EncodeUint64(req.TxIndex)
	txBytes, err := mpt.VerifyProof(header.TransactionsRoot, txKey, txProof)
	if err != nil {
		return ce.Prepend(err, "tx proof")
	}

	parsedTx, err := parseTransaction(txBytes)
	if err != nil {
		return ce.Prepend(err, "parse proven tx")
	}
	if parsedTx.Nonce != ps.Nonce {
		return ce.NewContractError(ce.ErrTransaction, "tx nonce does not match pending spend")
	}
	if parsedTx.ChainId != chainId && parsedTx.ChainId != 0 { // 0: signed for any chain, so for this one too
		return ce.NewContractError(ce.ErrTransaction, "tx chain id does not match contract chain id")
	}

	// CRIT #11 site 6 (SYSTEM, REJECT) + W4 Cluster F D-F-3 (HIGH #29):
	// vault TSS-sig recovery against ps.VaultAtQueue (snapshot at unmap
	// time), NOT the current vault. A vault change (TSS key rotation) between
	// unmap and confirmSpend no longer orphans the pending withdrawal.
	if ps.VaultAtQueue == "" || ps.VaultAtQueue == "0x0000000000000000000000000000000000000000" {
		return errors.New(
			"VaultAtQueue is zero — pre-upgrade PendingSpend entry; use clearNonce (with L1-proof-of-drop) or wait for W0 P0 state clearing",
		)
	}
	snapshottedVault, err := crypto.HexToAddress(ps.VaultAtQueue)
	if err != nil {
		return errors.New("VaultAtQueue parse failed: " + err.Error())
	}
	sighash := computeTxSighash(txBytes, parsedTx)
	recoveredSender, err := crypto.EcrecoverStrict(sighash, 27+parsedTx.V, padTo32(parsedTx.R), padTo32(parsedTx.S))
	if err != nil {
		return ce.Prepend(err, "ecrecover")
	}
	if recoveredSender == ([20]byte{}) {
		return ce.NewContractError(ce.ErrTransaction, "ecrecover returned zero address")
	}
	if recoveredSender != snapshottedVault {
		return ce.NewContractError(ce.ErrTransaction, "tx not signed by vault at queue time")
	}

	// D3: on a rolled withdrawal the roll (a 0-value self-transfer at the same
	// nonce) may be what mined. The vault's nonce is then spent, so the
	// withdrawal can never mine, and its value goes back to the withdrawer. A
	// withdrawal itself is never a 0-value transfer to the vault (an ETH one
	// carries its amount, an ERC-20 one goes to the token).
	if ps.Rolled && parsedTx.To == snapshottedVault && new(big.Int).SetBytes(parsedTx.Value).Sign() == 0 {
		// EVM-THEFT-FEE-SUBSTITUTION-BLIND-1: the roll too must stay within the
		// gas terms the bridge signed; a copy that burns more is a theft.
		// Once the owner has cleared it the value goes back all the same (this
		// transaction paid nobody), the gas does not.
		mismatch := gasSubstitution(ps, parsedTx)
		if mismatch != nil && !haltForSubstitutedSpend("roll", confirmedNonce, snapshottedVault, req.BlockHeight, mismatch.Error()) {
			return nil
		}
		if isPaused() {
			return errRefundWhilePaused
		}
		if mismatch == nil {
			settleRollGas(ps, parsedTx, header.BaseFeePerGas)
		}
		refundDroppedWithdrawal(ps, chainId)
		DeletePendingSpend(confirmedNonce)
		SetConfirmedNonce(confirmedNonce + 1)
		sdk.Log("withdrawal_lifecycle " + `{"action":"rolledBack","nonce":` + strconv.FormatUint(confirmedNonce, 10) +
			`,"from":"` + ps.From + `","amount":"` + ps.Amount.String() + `","asset":"` + ps.Asset + `"}`)
		return nil
	}

	psTo, err := crypto.HexToAddress(ps.To)
	if err != nil {
		return ce.Prepend(err, "pending spend destination")
	}
	// EVM-THEFT-NONCE-SUBSTITUTION-1 (row 54): from here the proven tx is
	// signed by the vault, at this authorized nonce, on this chain, in a
	// verified header. If its content is not the withdrawal (nor its roll,
	// handled above), the vault's signers signed a transaction the bridge never
	// authorized into an authorized nonce slot: a theft the count-based
	// reportUnauthorizedSpend cannot see (the nonce count matches). It used to
	// be refused here and left at that. Set the theft halt instead (the call
	// must succeed for the flag to persist); the spend stays open until the owner
	// has cleared it.
	if mismatch := withdrawalContentMismatch(ps, parsedTx, psTo); mismatch != nil {
		if haltForSubstitutedSpend("withdrawal", confirmedNonce, snapshottedVault, req.BlockHeight, mismatch.Error()) {
			closeSubstitutedSpend(ps)
		}
		return nil
	}

	// CONFIRM-RECEIPT-CAP-1: an ETH withdrawal whose receipt cannot be sent
	// (the recipient's code logged KBs, over the node's payload cap) is closed
	// on its inclusion proof, as the BTC bridge closes a payout. Its receipt is
	// settled later (settleWithdrawalReceipt).
	if req.ReceiptProof == "" {
		return closeOnInclusion(ps, parsedTx, header, req)
	}

	// --- Receipt proof: determine success or failure ---
	// EVM-T1: the receipt is the proof's leaf, so it is not sent on its own.
	receiptProofBytes, err := base64.StdEncoding.DecodeString(req.ReceiptProof)
	if err != nil {
		return ce.WrapContractError(ce.ErrInput, err, "receipt_proof is not base64")
	}

	receiptProof := splitProofNodes(receiptProofBytes)
	receiptKey := rlp.EncodeUint64(req.TxIndex)
	receiptBytes, err := mpt.VerifyProof(header.ReceiptsRoot, receiptKey, receiptProof)
	if err != nil {
		return ce.Prepend(err, "receipt proof")
	}

	receiptToParse := receiptBytes
	if len(receiptToParse) > 0 && receiptToParse[0] <= 0x7f {
		receiptToParse = receiptToParse[1:]
	}
	items, err := rlp.DecodeList(receiptToParse)
	if err != nil || len(items) < 1 {
		return ce.NewContractError(ce.ErrInput, "invalid receipt RLP")
	}
	paid := items[0].AsUint64() == 1
	// EVM-FEE-1: the real gas cost is settled from this receipt and header once
	// the pending spend is closed, on both branches (a reverted withdrawal
	// burned gas too).
	settled := *ps
	userGas, tokenGasFee := spendGasShares(ps)
	cumulative, _ := receiptCumulativeGas(receiptBytes)
	price := effectiveGasPrice(parsedTx, header.BaseFeePerGas)
	if paid && ps.Asset != constants.NativeAsset {
		// A36: a token that returns false instead of reverting leaves status 1
		// with nothing moved. Paid only with its Transfer from the vault to
		// the recipient.
		tokenAddr, _ := crypto.HexToAddress(ps.TokenAddress)
		logs, _ := parseReceiptLogs(receiptBytes) // unparsable: no logs, not paid
		paid = receiptHasTransfer(logs, tokenAddr, snapshottedVault, psTo)
	}

	if paid {
		DeletePendingSpend(confirmedNonce)
		SetConfirmedNonce(confirmedNonce + 1)
	} else {
		if isPaused() {
			return errRefundWhilePaused
		}
		// Reverted receipt (status=0): the tx MINED, so the L1 gas was
		// genuinely paid to the miner — that custody is gone. Only the tx
		// VALUE (ps.Amount) returned to the vault; refund exactly that.
		// The gas cost stays borne by whoever funded it: the withdrawer's
		// prepaid fee (ETH path) or the gas reserve (ERC-20 path).
		//
		// Supersedes pentest EVM-C4's reserve refund here, which restored
		// the reserve counter for gas that HAD been spent, overstating the
		// reserve vs the real vault balance. The reserve/fee is restored
		// only where nothing was spent — the proven-dropped path
		// (refundDroppedWithdrawal). Reserve liveness: to_reserve top-ups fund
		// it (DEPOSIT-FREE-1 removed the deposit tax, as the BTC bridge's fee
		// reserve is funded by top-ups), and dropped-tx restores now work.
		// big.Int/wei: IncBalance and the supply adds cannot overflow, so the
		// int64 best-effort/drift-marker path from 30710e4 is unnecessary here.
		//
		refundRevertedWithdrawal(ps)
		DeletePendingSpend(confirmedNonce)
		SetConfirmedNonce(confirmedNonce + 1)
	}
	finishWithdrawalGas(&settled, userGas, tokenGasFee, cumulative, price, req.BlockHeight, req.TxIndex)

	return nil
}

// closeSubstitutedSpend closes a withdrawal whose number another transaction
// spent on L1: it can never be mined, and while it is open every later
// withdrawal and the next key change wait. Nothing is credited, because the
// substitute may have paid the receiver. The log names what the owner has to
// look at.
func closeSubstitutedSpend(ps *PendingSpend) {
	DeletePendingSpend(ps.Nonce)
	SetConfirmedNonce(ps.Nonce + 1)
	sdk.Log("security|evm-theft-unpaid|nonce=" + strconv.FormatUint(ps.Nonce, 10) + "|from=" + ps.From + "|to=" + ps.To +
		"|a=" + ps.Asset + "|v=" + ps.Amount.String())
}

func HandleTransfer(params *TransferParams) error {
	if isPaused() {
		return ce.NewContractError(ce.ErrIntent, "contract is paused")
	}
	env := sdk.GetEnv()
	if err := checkAuth(env); err != nil {
		return err
	}
	caller := env.Caller.String()

	amount, ok := new(big.Int).SetString(params.Amount, 10)
	if !ok || amount.Sign() <= 0 {
		return ce.NewContractError(ce.ErrInput, "invalid amount")
	}

	// review2 #43 / A5: a recipient that is not a Magi identity (empty, or a
	// malformed name) would hold funds no one can sign for. Reject it.
	if err := requireValidRecipient(params.To); err != nil {
		return err
	}

	// E1 (RV re-verify): reject free-form assets that would inject ledger keys.
	if err := requireAllowedAsset(params.Asset); err != nil {
		return err
	}

	if !DecBalance(caller, params.Asset, amount) {
		return ce.NewContractError(ce.ErrBalance, "insufficient balance")
	}
	IncBalance(params.To, params.Asset, amount)
	return nil
}

func HandleTransferFrom(params *TransferParams) error {
	if isPaused() {
		return ce.NewContractError(ce.ErrIntent, "contract is paused")
	}
	env := sdk.GetEnv()
	if err := checkAuth(env); err != nil {
		return err
	}
	caller := env.Caller.String()

	amount, ok := new(big.Int).SetString(params.Amount, 10)
	if !ok || amount.Sign() <= 0 {
		return ce.NewContractError(ce.ErrInput, "invalid amount")
	}

	// review2 #43 / A5: reject a recipient that is not a Magi identity.
	if err := requireValidRecipient(params.To); err != nil {
		return err
	}

	// E1 (RV re-verify): reject free-form assets that would inject ledger keys.
	if err := requireAllowedAsset(params.Asset); err != nil {
		return err
	}

	allowance := GetAllowance(params.From, caller, params.Asset)
	if allowance.Cmp(amount) < 0 {
		return ce.NewContractError(ce.ErrBalance, "insufficient allowance")
	}

	if !DecBalance(params.From, params.Asset, amount) {
		return ce.NewContractError(ce.ErrBalance, "insufficient balance")
	}
	SetAllowance(params.From, caller, params.Asset, new(big.Int).Sub(allowance, amount))
	IncBalance(params.To, params.Asset, amount)
	return nil
}

func HandleApprove(params *AllowanceParams) error {
	if isPaused() {
		return ce.NewContractError(ce.ErrIntent, "contract is paused")
	}
	env := sdk.GetEnv()
	if err := checkAuth(env); err != nil {
		return err
	}
	caller := env.Caller.String()

	amount, ok := new(big.Int).SetString(params.Amount, 10)
	if !ok || amount.Sign() < 0 {
		return ce.NewContractError(ce.ErrInput, "invalid amount")
	}

	// E1 (RV re-verify): reject free-form assets that would inject ledger keys.
	if err := requireAllowedAsset(params.Asset); err != nil {
		return err
	}
	// ALLOW-1: the spender must be a Magi identity (see constants.AllowanceDelimiter).
	if err := requireValidSpender(params.Spender); err != nil {
		return err
	}

	SetAllowance(caller, params.Spender, params.Asset, amount)
	return nil
}

// Helpers

// parseCalldataInstructions interprets the PROVEN L1 transaction calldata of a
// native-ETH deposit (parsedTx.Data) as the depositor's routing instructions.
// Because the calldata is part of the depositor's signed, MPT-proven
// transaction, these instructions are bound to the depositor — unlike the
// relayer-supplied params.Instructions, which are no longer trusted or read.
//
// Wire format: UTF-8 "key=value" pairs separated by '&' (query-string style),
// e.g. "deposit_to=hive:alice", "swap_to=hive:alice&asset_out=hbd", or
// "to_reserve=1". A plain ETH transfer carries empty calldata, which yields no
// instructions and credits the sender's derived DID.
func parseCalldataInstructions(calldata []byte) []string {
	if len(calldata) == 0 {
		return nil
	}
	parts := strings.Split(string(calldata), "&")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// expandInstructionKey maps a short instruction key to its long form (EXPLICIT-1
// / D1): s=swap_to, a=asset_out, c=destination_chain, m=min_amount_out,
// d=deposit_to, b=beneficiary, r=ref_bps, f=max_fee. Anything else is returned
// unchanged.
func expandInstructionKey(instr string) string {
	if len(instr) < 2 || instr[1] != '=' {
		return instr
	}
	switch instr[0] {
	case 's':
		return "swap_to" + instr[1:]
	case 'a':
		return "asset_out" + instr[1:]
	case 'c':
		return "destination_chain" + instr[1:]
	case 'm':
		return "min_amount_out" + instr[1:]
	case 'd':
		return "deposit_to" + instr[1:]
	case 'b':
		return "beneficiary" + instr[1:]
	case 'r':
		return "ref_bps" + instr[1:]
	case 'f':
		return "max_fee" + instr[1:]
	}
	return instr
}

// positiveInteger reports whether s is a base-10 integer above zero (digits
// only), the only min_amount_out that protects a swap.
func positiveInteger(s string) bool {
	if s == "" || len(s) > 78 {
		return false
	}
	nonZero := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return false
		}
		if c != '0' {
			nonZero = true
		}
	}
	return nonZero
}

// evmSwapSettles reports whether a swap paid from Ethereum may settle on chain
// (EXPLICIT-1 / D2). It must be named: HIVE, ETH, BTC, or MAGI written out.
//
// BTC (owner 12-17: ETH/USDC on Ethereum -> BTC on Bitcoin is a core swap): a
// payout on Bitcoin cannot come back to a Magi balance. The router pays it in
// the same call (dex-router-v2 settleToChain: the BTC mapping's unmap, no
// refundTo), and the BTC mapping never queues a withdrawal a contract asks for
// (unmap_queue.go isOwnDirectWithdrawal): it builds it or refuses it, and a
// refusal (bad or wrong-network address, under the minimum, vault busy)
// reverts the router call, so the deposit is owed home to Ethereum like any
// other swap that did not run.
func evmSwapSettles(chain string) bool {
	switch strings.ToUpper(strings.TrimSpace(chain)) {
	case "HIVE", "ETH", "BTC", "MAGI":
		return true
	}
	return false
}

// bech32Charset and base58Alphabet are the characters a Bitcoin address may use.
const (
	bech32Charset  = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)

// bitcoinPayoutAddress reports whether s has the shape of a plain address on the
// Bitcoin network that pairs with the deposit's chain: Bitcoin mainnet for
// Ethereum mainnet (chain id 1), testnet3 otherwise. Only the shape: the BTC
// mapping contract decodes the address and refuses another network's
// (unmapping.go ADDR-1), and that refusal reverts the router call, so the
// deposit is owed home. This keeps a Hive name, an 0x address or a DID from
// being sent to Bitcoin as a payout address.
func bitcoinPayoutAddress(s string, mainnet bool) bool {
	hrp, legacy := "tb1", "mn2"
	if mainnet {
		hrp, legacy = "bc1", "13"
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, hrp) {
		// bech32 / bech32m: one case throughout, 42 (P2WPKH) to 62 (P2WSH, P2TR)
		// characters for the outputs Bitcoin pays today, BIP173's 90 at most.
		if s != lower && s != strings.ToUpper(s) {
			return false
		}
		if len(s) < 14 || len(s) > 90 {
			return false
		}
		for _, c := range lower[len(hrp):] {
			if !strings.ContainsRune(bech32Charset, c) {
				return false
			}
		}
		return true
	}
	// base58: P2PKH / P2SH, 26 to 35 characters.
	if len(s) < 26 || len(s) > 35 || !strings.ContainsRune(legacy, rune(s[0])) {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune(base58Alphabet, c) {
			return false
		}
	}
	return true
}

// hasToReserveInstruction reports whether the depositor asked to route the whole
// deposit into the ETH gas reserve. Takes precedence over any other instruction.
func hasToReserveInstruction(instructions []string) bool {
	for _, instr := range instructions {
		if instr == "to_reserve=1" || instr == "to_reserve=true" {
			return true
		}
	}
	return false
}

// routeDeposit returns the L2 destination for a deposit, or dispatches a DEX
// swap (returning "") when swap_to/asset_out instructions are present.
//
// review6 follow-up: callers pass ONLY depositor-authorized instructions.
// Native ETH sources them from the PROVEN L1 calldata (parseCalldataInstructions
// in HandleMap) and MagiDeposit from its Deposit log's recipient field
// (deposit_contract.go), so honoring deposit_to / swap_to here is safe: the
// depositor signed them. A plain ERC-20 transfer never calls routeDeposit (a
// Transfer event carries no depositor-signed intent): it is owed home.
// chainId is threaded so the default DID derives from the deposit chain.
// held is true when the deposit is owed home (EXPLICIT-1: no usable instruction,
// or a swap that did not run): routeDeposit has already held it on
// OwedHomeHoldAccount and recorded the debt, and dest is the address it is owed
// to (for the refund log). The caller credits nothing.
func routeDeposit(sender [20]byte, instructions []string, asset string, amount *big.Int, chainId uint64) (string, bool) {
	did := crypto.AddressToDID(sender)
	dest := did
	explicit := false
	var swapTo, rawSwapTo, assetOut, destChain string
	var minAmountOut *string
	var beneficiary *string
	var refBps *uint64
	var maxFee *int64
	feeBad := false
	// EXPLICIT-1 (owner 12-02, THORChain): a deposit is credited only to an
	// account the depositor's own signed instructions name (deposit_to). Every
	// other deposit that does not end in a swap (no instruction, an unusable one,
	// an incomplete swap, a swap that did not run) is OWED HOME: the caller holds
	// it on OwedHomeHoldAccount (holdOwedHome) and the bot's keeper sends it back
	// to the address on Ethereum, as THORChain refunds an inbound with an empty or
	// invalid memo (handler_observed_tx_helpers.go refundTx). It is never credited
	// to the sender's own Magi account. It is held HERE (holdOwedHome credits the
	// hold before it records the debt, so a dust amount can leave the hold);
	// held=true tells the caller it is already held and dest is the sender's
	// did:pkh, the address it is owed to.
	// R2 (12-02 review; BTC MapSwap / SENDER-REFUND-1, THORChain refundTx): a
	// deposit that asks for a swap is a swap. If it does not run, or the router
	// leaves part of it, it goes back to the sender on Ethereum, never to a Magi
	// balance, even one named by deposit_to (owner 11-21: a swap ends on Magi only
	// when its sender was a Magi balance). deposit_to credits only a deposit that
	// asks for no swap.
	swapAsked := false
	fallback := func() (string, bool) {
		if explicit && !swapAsked {
			return dest, false
		}
		resetOwedHomeReverts(did, asset)
		holdOwedHome(did, asset, amount)
		return did, true
	}

	// MED-66 (T2-7/CF-EVM-4) site 2: bound the instruction list. Routing needs
	// only a handful of directives; an over-cap list is an attacker paying dust
	// to force unbounded per-element string-slicing. Over the cap, skip
	// instruction parsing entirely and credit the depositor's own derived DID.
	// (Note: native-ETH instructions are now depositor-signed calldata — the
	// old H9 "ignore all eth instructions" stance was reversed by the
	// parseCalldataInstructions work; the bound still applies as a DoS guard.)
	if len(instructions) > constants.MaxDepositInstructions {
		return fallback()
	}
	for _, raw := range instructions {
		// EXPLICIT-1 / D1: the short keys MagiDeposit's 128-byte recipient needs
		// (s, a, c, m, d) mean exactly the long ones (THORChain compacts its memos
		// for chain size limits the same way: "=" for swap, one-letter assets).
		instr := expandInstructionKey(raw)
		// A5: a destination that is not a Magi identity is ignored, so the
		// deposit is owed home (EXPLICIT-1). Refusing the map instead would
		// strand the ETH on L1, since the depositor-signed calldata is final.
		if len(instr) > 11 && instr[:11] == "deposit_to=" {
			if id, ok := namedIdentity(instr[11:]); ok {
				dest = id
				explicit = true
			}
		}
		if len(instr) >= 8 && instr[:8] == "swap_to=" {
			swapAsked = true
			rawSwapTo = instr[8:]
			if id, ok := namedIdentity(instr[8:]); ok {
				swapTo = id
			}
		}
		if len(instr) > 10 && instr[:10] == "asset_out=" {
			assetOut = instr[10:]
		}
		if len(instr) > 18 && instr[:18] == "destination_chain=" {
			destChain = instr[18:]
		}
		// A8: forward the depositor's min_amount_out. The calldata is public
		// on L1 minutes before the map lands, so without a floor anyone could
		// move the pool first and the swap ran at whatever price was left.
		if len(instr) > 15 && instr[:15] == "min_amount_out=" {
			if v, ok := slippageFloor(instr[15:]); ok {
				minAmountOut = &v
			}
		}
		// AFFILIATE-HBD-1 (owner 12-18): the interface's fee, THORChain's
		// affiliate and Chainflip's broker fee. Passed to the router, which
		// takes it once, at the swap's HBD point, and refuses more than 1,000
		// bps. A fee that cannot be read leaves the swap unrun, so the deposit
		// is owed home (THORChain refunds a memo whose affiliate is bad).
		if len(instr) > 12 && instr[:12] == "beneficiary=" {
			if id, ok := namedIdentity(instr[12:]); ok {
				beneficiary = &id
			} else {
				feeBad = true
			}
		}
		if len(instr) > 8 && instr[:8] == "ref_bps=" {
			if v, err := strconv.ParseUint(instr[8:], 10, 16); err == nil {
				refBps = &v
			} else {
				feeBad = true
			}
		}
		// The payout's fee limit. One that cannot be read leaves the swap unrun
		// as well: it must not run without the limit its depositor asked for.
		if strings.HasPrefix(instr, "max_fee=") {
			if v, err := strconv.ParseInt(instr[8:], 10, 64); err == nil && v > 0 {
				maxFee = &v
			} else {
				feeBad = true
			}
		}
	}

	// A payout on Bitcoin goes to a plain Bitcoin address (the router passes the
	// recipient to the BTC mapping's unmap as is, as payoutreturn.go does for a
	// Bitcoin sender's refund). Only that: a Magi identity (hive:, 0x, a DID)
	// named for a Bitcoin payout leaves the swap unrun, so it is owed home.
	if strings.EqualFold(strings.TrimSpace(destChain), "BTC") {
		swapTo = ""
		if bitcoinPayoutAddress(rawSwapTo, chainId == 1) {
			swapTo = rawSwapTo
		}
	}

	// RP-8: a swap runs at the moment the map lands, which any mapper picks.
	// Without the depositor's min_amount_out that timing could be used to
	// trade against the swap, so it is honoured only with a positive one (as the
	// BTC mapping contract refuses 0). EXPLICIT-1 / D2: and only with a
	// destination chain the swap may settle on from Ethereum (THORChain always
	// names the target chain; nothing defaults into an internal balance).
	// Otherwise the deposit is owed home (fallback), or credited to an explicit
	// deposit_to.
	if swapTo != "" && assetOut != "" && minAmountOut != nil && positiveInteger(*minAmountOut) && evmSwapSettles(destChain) && !feeBad {
		routerIdPtr := sdk.StateGetObject(constants.RouterContractIdKey)
		if routerIdPtr == nil || *routerIdPtr == "" {
			return fallback()
		}
		routerId := *routerIdPtr
		env := sdk.GetEnv()
		selfAddr := "contract:" + env.ContractId

		IncBalance(selfAddr, asset, amount)
		// MED-34 (M23-F18), ported to big.Int: grant the router allowance
		// ADDITIVELY rather than overwriting it, so a concurrent swap-routed
		// deposit's residual is not clobbered by a flat SetAllowance. Only THIS
		// call's contribution is removed on cleanup below. big.Int cannot
		// overflow, so no SafeAdd guard is needed.
		routerSpender := "contract:" + routerId
		prevAllowance := GetAllowance(selfAddr, routerSpender, asset)
		SetAllowance(selfAddr, routerSpender, asset, new(big.Int).Add(prevAllowance, amount))

		instrJSON, _ := json.Marshal(DexInstruction{
			Type:             "swap",
			Version:          "1.0.0",
			AssetIn:          asset,
			AmountIn:         amount.String(),
			AssetOut:         assetOut,
			Recipient:        swapTo,
			DestinationChain: destChain,
			MinAmountOut:     minAmountOut,
			Beneficiary:      beneficiary,
			RefBps:           refBps,
			MaxFee:           maxFee,
			// R2: a payout that comes back after the swap is owed home to the
			// sender's address (creditWithdrawalRefund holds it for an Ethereum
			// identity), never credited to a deposit_to account.
			ReturnAddress: &ReturnAddress{Chain: "MAGI", Address: did},
		})

		// A9 (RV re-verify): call the router with try/catch so a router that
		// ABORTS does not trap this deposit's whole `map` (pre-fix: an aborting
		// router reverted the entire deposit tx, the slot stayed unobserved, and
		// the depositor-signed L1 calldata could never be changed — the deposit
		// was permanently stuck). With Try, a router revert returns
		// {"ok":false,...} and its state is rolled back, so we can fall through
		// and credit the depositor in the original asset instead. (On a consensus
		// line where try/catch is not yet active the node ignores Try and the
		// legacy abort-propagates behaviour applies — no worse than before.)
		result := sdk.ContractCall(routerId, "execute", string(instrJSON), &sdk.ContractCallOptions{Try: true})
		// MED-34 (M23-F18): restore the allowance to the pre-grant snapshot
		// (prevAllowance) so exactly THIS call's additive grant is removed and
		// any concurrent routed deposit's residual survives. Magi WASM dispatch
		// is synchronous, so on SUCCESS the router already consumed `amount`
		// (slot == prevAllowance, so this is a no-op restore) and on FAILURE the
		// slot still reads prevAllowance+amount (this removes the grant; the
		// self-credit is reversed below).
		// What the router did not pull of THIS deposit (per-swap provenance).
		unspent := new(big.Int).Sub(GetAllowance(selfAddr, routerSpender, asset), prevAllowance)
		if unspent.Sign() < 0 || unspent.Cmp(amount) > 0 {
			unspent.SetInt64(0)
		}
		SetAllowance(selfAddr, routerSpender, asset, prevAllowance)

		if !tryCallSucceeded(result) {
			// Router call failed/reverted. Reverse the self-balance credit and
			// fall through to credit the depositor directly with the original asset.
			DecBalance(selfAddr, asset, amount)
			// Say why (as the BTC mapping contract's "swaprefund|...|r=" line does):
			// without it a swap that did not run looks like a plain deposit to the
			// user, the indexer and the bot.
			sdk.Log("swapfail|t=" + did + "|a=" + asset + "|d=" + amount.String() + "|r=" + tryCallError(result))
			return fallback()
		}
		if unspent.Sign() > 0 {
			// A router that reports success but left part of the deposit unpulled:
			// that part would stay on this contract's own account for good.
			DecBalance(selfAddr, asset, unspent)
			resetOwedHomeReverts(did, asset) // R2: owed home, even with deposit_to
			holdOwedHome(did, asset, unspent)
			sdk.Log("swapleft|t=" + did + "|a=" + asset + "|d=" + unspent.String())
		}
		return "", false
	}

	return fallback()
}

// isPaused: the owner paused the bridge, or a theft report is open (clearTheftHalt).
func isPaused() bool {
	data := sdk.StateGetObject(constants.PausedKey)
	return data != nil && *data == "1" || TheftHalted()
}

// tryCallError is the reason a failed try/catch ContractCall gives, for a log
// line: the callee's error text ("reverted: <text>"), or what was wrong with the
// outcome itself. Log fields are pipe-delimited, so the text is kept on one line
// without pipes and capped at maxLogReason bytes.
func tryCallError(result *string) string {
	if result == nil {
		return "no result"
	}
	var outcome struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(*result), &outcome); err != nil {
		return "unparseable result"
	}
	if outcome.Error == "" {
		return "reverted"
	}
	reason := "reverted: " + strings.Map(func(r rune) rune {
		if r == '|' || r == '\n' || r == '\r' {
			return ' '
		}
		return r
	}, outcome.Error)
	if len(reason) > maxLogReason {
		cut := maxLogReason
		for cut > 0 && !utf8.RuneStart(reason[cut]) {
			cut-- // never cut inside a multi-byte character
		}
		reason = reason[:cut]
	}
	return reason
}

// maxLogReason bounds the free text a contract error may put in a log line.
const maxLogReason = 160

// tryCallSucceeded reports whether a try/catch ContractCall (A9) succeeded.
// With ContractCallOptions.Try the host returns a structured outcome
// {"ok":bool,"result":...,"error":...}; a nil return, an unparseable body, or
// "ok":false all mean the callee did not succeed. A plain (non-Try) call that
// aborts traps the caller and never returns here, so this is only reached with
// the structured body (or a genuine nil).
func tryCallSucceeded(result *string) bool {
	if result == nil {
		return false
	}
	// When try/catch is chain-active the host returns {"ok":bool,...}; branch on
	// it. When it is NOT active the node ignores Try and returns the callee's
	// RAW result on success (and traps on revert, so we never get here on
	// failure). So: an "ok" field present => use it; absent => any non-nil
	// result is a legacy success. Using a pointer distinguishes "ok":false from
	// a result that simply has no ok field.
	var outcome struct {
		Ok *bool `json:"ok"`
	}
	if err := json.Unmarshal([]byte(*result), &outcome); err != nil {
		return true // non-JSON raw success result (legacy, Try inactive)
	}
	if outcome.Ok != nil {
		return *outcome.Ok
	}
	return true
}

// E1 (RV re-verify): the ledger balance key is `a-{address}-{asset}` and the
// allowance key is `q-{owner}-{spender}-{asset}`. Because `asset` was free-form,
// a caller could pick an asset string that makes `a-{caller}-{asset}` collide
// with another account's key — e.g. caller `hive:milo`, asset `hpr-eth` aliases
// `a-hive:milo-hpr-eth`, the ETH balance of account `hive:milo-hpr`. Every
// balance/allowance-mutating user path must therefore reject any asset that is
// not the native "eth" or a token symbol this contract actually registered.
// RegisterToken writes the `as-{symbol}` marker so this check is O(1) and needs
// no symbol index. A fresh EVM deployment has no legacy balances to migrate.
func isAllowedAsset(asset string) bool {
	if asset == constants.NativeAsset {
		return true
	}
	if asset == "" {
		return false
	}
	marker := sdk.StateGetObject(constants.AllowedSymbolPrefix + asset)
	return marker != nil && *marker == "1"
}

func requireAllowedAsset(asset string) error {
	if !isAllowedAsset(asset) {
		return ce.NewContractError(ce.ErrInput, "unknown asset: must be 'eth' or a registered token symbol")
	}
	return nil
}

// TokenBySymbol returns the registered token a symbol belongs to (ts- index,
// M15-N5) and its L1 address ("0x..."), or nil.
func TokenBySymbol(symbol string) (*TokenInfo, string) {
	if symbol == "" {
		return nil, ""
	}
	ref := sdk.StateGetObject(constants.TokenSymbolPrefix + symbol)
	if ref == nil {
		return nil, ""
	}
	i := strings.Index(*ref, constants.DirPathDelimiter)
	if i < 0 {
		return nil, ""
	}
	chainId, err := strconv.ParseUint((*ref)[:i], 10, 64)
	if err != nil {
		return nil, ""
	}
	raw, err := hex.DecodeString((*ref)[i+1:])
	if err != nil || len(raw) != 20 {
		return nil, ""
	}
	var addr [20]byte
	copy(addr[:], raw)
	t := getTokenInfo(chainId, addr)
	if t == nil || t.Symbol != symbol {
		return nil, ""
	}
	return t, "0x" + hex.EncodeToString(addr[:])
}

// getTokenInfo / RegisterToken — W4 Cluster B CRIT #6 Site 10: token
// registry now keyed by (chainId, addr) so the same ERC-20 address on
// different chains is a distinct registry entry. Pre-fix the registry
// was keyed only by addr, so a chainId pivot (or a deploy on a forked
// testnet) could silently inherit registrations.
func getTokenInfo(chainId uint64, addr [20]byte) *TokenInfo {
	key := constants.TokenRegistryPrefix + strconv.FormatUint(
		chainId,
		10,
	) + constants.DirPathDelimiter + hex.EncodeToString(
		addr[:],
	)
	data := sdk.StateGetObject(key)
	if data == nil {
		return nil
	}
	// Format: symbol|decimals|minWithdrawal
	fields := splitPipe(*data)
	if len(fields) < 2 {
		return nil
	}
	dec, _ := strconv.ParseUint(fields[1], 10, 8)
	info := &TokenInfo{Symbol: fields[0], Decimals: uint8(dec)}
	if len(fields) >= 3 {
		info.MinWithdrawal, _ = strconv.ParseInt(fields[2], 10, 64)
	}
	if info.MinWithdrawal <= 0 {
		info.MinWithdrawal = constants.MinUSDCWithdrawal
	}
	// USDC-1 B / USDC-GAS-1: optional 4th/5th fields (absent = 0 = defaults).
	if len(fields) >= 5 {
		info.RevertFee, _ = strconv.ParseInt(fields[3], 10, 64)
		info.GasLimit, _ = strconv.ParseUint(fields[4], 10, 64)
	}
	return info
}

// RegisterToken — W4 Cluster B CRIT #6 Site 10: store key now includes chainId.
//
// M15-N5: a ledger symbol belongs to one token. Deposits credit the ledger
// asset named by the depositing token's symbol and unmapERC20 pays out the
// token it is given, so a second token registered under "usdc" would credit
// real usdc balances with whatever it is worth, withdrawable as the first
// token. And a registered token's symbol cannot change: its balances and
// supply sit under the old symbol, which unmapERC20 and unmapFrom (RV-1) would
// no longer accept for that token. Re-registering a token under its own
// symbol (to change min_withdrawal, or decimals while nobody holds it) is allowed.
func RegisterToken(chainId uint64, addr [20]byte, symbol string, decimals uint8, minWithdrawal int64) error {
	return RegisterTokenFull(chainId, addr, symbol, decimals, minWithdrawal, 0, 0)
}

// RegisterTokenFull also sets the token's revert fee (USDC-1 B) and L1 gas
// limit (USDC-GAS-1); main.go validates both. The record keeps its 3-field
// form when both are 0, so tokens registered before keep their exact state.
func RegisterTokenFull(chainId uint64, addr [20]byte, symbol string, decimals uint8, minWithdrawal, revertFee int64, gasLimit uint64) error {
	ref := strconv.FormatUint(chainId, 10) + constants.DirPathDelimiter + hex.EncodeToString(addr[:])
	cur := getTokenInfo(chainId, addr)
	if cur != nil && cur.Symbol != symbol {
		return errors.New("token is registered as " + cur.Symbol + ": its symbol cannot change")
	}
	// The default cap per block is in whole tokens: other decimals (or a call that
	// leaves them out) lift it by powers of ten, or refuse every withdrawal.
	if cur != nil && cur.Decimals != decimals && GetSupply(symbol).Active.Sign() > 0 {
		return errors.New("token has " + strconv.Itoa(int(cur.Decimals)) + " decimals: they cannot change while anybody holds it")
	}
	if owner := sdk.StateGetObject(constants.TokenSymbolPrefix + symbol); owner != nil && *owner != ref {
		return errors.New("symbol " + symbol + " belongs to token " + *owner)
	}
	// A symbol registered before the ts- index existed has its as- marker but
	// no owner record; it belongs to another token unless it is this one's.
	if cur == nil && isAllowedAsset(symbol) {
		return errors.New("symbol " + symbol + " is already a registered asset")
	}
	key := constants.TokenRegistryPrefix + ref
	record := symbol + "|" + strconv.FormatUint(uint64(decimals), 10) + "|" + strconv.FormatInt(minWithdrawal, 10)
	if revertFee != 0 || gasLimit != 0 {
		record += "|" + strconv.FormatInt(revertFee, 10) + "|" + strconv.FormatUint(gasLimit, 10)
	}
	sdk.StateSetObject(key, record)
	// E1 (RV re-verify): mark the symbol as an allowed ledger asset so
	// transfer/approve/unmapFrom can reject any other free-form asset string.
	sdk.StateSetObject(constants.AllowedSymbolPrefix+symbol, "1")
	sdk.StateSetObject(constants.TokenSymbolPrefix+symbol, ref)
	indexTokenSymbol(symbol) // A01: a rotation books every registered asset
	// P2: the withdrawal accumulator is created here, not by a user's withdrawal.
	EnsureWithdrawAccumulator(symbol)
	return nil
}

// checkAuth refuses a fund-moving call that the sender did not sign with active
// authority (A2). A posting signature also makes its signer the Caller, so
// without this a posting key (often held by front ends) could transfer, approve
// or unmap the account's funds. An L2 tx lists every DID that signed it in
// RequiredAuths, so a did:pkh signer passes. Mirrors checkAuth in the BTC
// mapping contract (mapping/utils.go).
// pricingHeader is the newest stored L1 header, for pricing a new withdrawal.
//
// LOW 10: it is refused when it is older than constants.MaxPricingHeaderAge
// against the L2 block time. A stalled verifier would otherwise price the
// withdrawal on an old base fee, and an underpriced withdrawal holds the single
// queue until an admin replaceWithdrawal. A block time the contract cannot read
// (the node always supplies one) skips the check.
func pricingHeader() (*blocklist.EthBlockHeader, error) {
	header := blocklist.GetHeader(blocklist.GetLastHeight())
	if header == nil {
		return nil, ce.NewContractError(ce.ErrInitialization, "no block headers available")
	}
	if now, ok := blockTime(sdk.GetEnv().Timestamp); ok && now > header.Timestamp && now-header.Timestamp > constants.MaxPricingHeaderAge {
		return nil, ce.NewContractError(ce.ErrInitialization,
			"newest L1 header is "+strconv.FormatUint(now-header.Timestamp, 10)+"s old: withdrawals wait until the header feed catches up")
	}
	return header, nil
}

// blockTime parses the L2 block timestamp (Hive's "2006-01-02T15:04:05", UTC).
func blockTime(ts string) (uint64, bool) {
	for _, layout := range []string{"2006-01-02T15:04:05", time.RFC3339} {
		if t, err := time.Parse(layout, ts); err == nil && t.Unix() > 0 {
			return uint64(t.Unix()), true
		}
	}
	return 0, false
}

// validIdentity reports whether addr is a Magi identity the runtime recognises
// (user, key, contract or system address), per the node's system.verify_address.
func validIdentity(addr string) bool {
	return sdk.VerifyAddress(addr) != string(sdk.AddressDomainUnknown)
}

// slippageFloor reads a min_amount_out value and reports whether it is a usable
// floor: decimal digits only, no sign, no leading zero, at least 1, and within
// uint256's 78 digits.
//
// RP-8 gates the swap on the floor being PRESENT, on the reasoning that a map
// lands at a moment any mapper picks, so a swap with no floor could be traded
// against. A value of "0" satisfies presence and nothing else: the DEX pool
// checks `if MinAmountOut != nil`, so "0" is forwarded and passes trivially,
// making it identical in effect to the absent case RP-8 exists to refuse. A
// non-numeric or negative value is the same hole by another route. Each of
// them turned RP-8 into a formality that an instruction could opt out of.
//
// A value that is not a usable floor is treated as absent, which puts the
// deposit on RP-8's own path: no swap runs and the amount is owed home for the
// depositor to claim. That is deliberately not a refusal -- the instruction is
// already final on L1, so refusing the map would strand the funds.
func slippageFloor(v string) (string, bool) {
	if len(v) == 0 || len(v) > 78 || v[0] == '0' {
		return "", false // "" , over uint256, and "0"/"0123" alike
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return "", false // a sign, a decimal point, or anything else
		}
	}
	return v, true
}

// namedIdentity reads the identity an instruction value names, canonical, and
// reports whether it named one at all.
//
// It accepts the bare 0x form of an Ethereum address as the DID it stands for,
// which the 128-byte recipient bound makes necessary rather than convenient: a
// MagiDeposit recipient field is capped at MaxDepositRecipientLen, and a swap
// that pays out on Ethereum needs 135 bytes when its address is spelled as a
// full did:pkh:eip155:1: DID -- it cannot be sent. The same instruction naming
// the bare address needs 118 and fits. Without this, an Ethereum payout is not
// expressible through the deposit channel at all, and because A5 ignores a
// value it does not recognise, asking for one failed silently.
//
// The 0x form is turned into a DID by decoding the address and re-deriving it
// (crypto.AddressToDID), never by pasting the prefix onto the text, so the
// result is always correctly EIP-55 checksummed whatever case was sent.
// Everything else is canonicalized and left to sdk.VerifyAddress, so a
// hive: account is unaffected and a DID that was sent in the wrong case comes
// out canonical -- which is what reaches the DEX router as the recipient.
func namedIdentity(v string) (string, bool) {
	if len(v) == 42 && (v[0] == '0' && (v[1] == 'x' || v[1] == 'X')) {
		if addr, err := crypto.HexToAddress(v[2:]); err == nil {
			return crypto.AddressToDID(addr), true
		}
		return "", false
	}
	id := crypto.CanonicalIdentity(v)
	return id, validIdentity(id)
}

func requireValidRecipient(to string) error {
	if !validIdentity(to) {
		return ce.NewContractError(ce.ErrInput, "invalid recipient address \""+to+"\"")
	}
	return nil
}

func requireValidSpender(spender string) error {
	if !validIdentity(spender) {
		return ce.NewContractError(ce.ErrInput, "invalid spender address \""+spender+"\"")
	}
	return nil
}

func checkAuth(env sdk.Env) error {
	if !slices.Contains(env.Sender.RequiredAuths, env.Sender.Address) {
		return ce.NewContractError(ce.ErrNoPermission, "active auth required to send funds")
	}
	return nil
}

// TssVaultAddress is the L1 address of the contract's "primary" TSS key: the
// vault.
//
// A18: the vault used to be an admin-set address (setVault) that nothing tied
// to the key the TSS group holds, and the bot only warned on a mismatch. An
// owner key, or a typo, could point deposits at an address the bridge cannot
// spend from. Now the bridge holds funds only at the key's own address. A
// deprecated key still owns its address, so deposits to it keep being credited;
// signing still needs the key active (requireTssKey). The address is cached per
// public key so the curve math runs once.
func TssVaultAddress() ([20]byte, bool) {
	// A01: the vault is the ACTIVE generation's address. A pre-rotation
	// contract's "primary" key folds into generation 0 (Active once it has
	// passed the vault check, so the address is the one it always was).
	v, ok := ActiveVault()
	if !ok {
		return [20]byte{}, false
	}
	return GenAddress(&v)
}

func requireTssKey() error { return requireKeyActive(ActiveKeyName()) }

// requireSpendKey requires the key that signs for ps (its generation's, A01)
// to be active.
func requireSpendKey(ps *PendingSpend) error { return requireKeyActive(spendKeyName(ps)) }

func requireKeyActive(name string) error {
	keyInfo := sdk.TssGetKey(name)
	if keyInfo == "" || keyInfo == "fail" {
		return ce.NewContractError(ce.ErrAuth, "TSS key not available")
	}
	// A6 (RV re-verify): TssGetKey returns "status,pubkey,algo[,...]". Pre-fix we
	// only rejected ""/"fail", so a DEPRECATED (or "deleted") key passed: the
	// unmap debited the user and queued a pending spend, but the host then
	// refused to sign it and there is no cancel path for a never-signed spend —
	// funds stuck. Require the key be ACTIVE before committing any debit.
	status := keyInfo
	if i := strings.IndexByte(keyInfo, ','); i >= 0 {
		status = keyInfo[:i]
	}
	if status != "active" {
		return ce.NewContractError(ce.ErrAuth, "TSS key is not active (status: "+status+")")
	}
	return nil
}

func getGasReserve() *big.Int {
	data := sdk.StateGetObject(constants.GasReserveKey)
	if data == nil {
		return new(big.Int)
	}
	return parseAmount(*data)
}

func addGasReserve(amount *big.Int) {
	// big.Int/wei: the reserve accumulator is full wei and cannot overflow,
	// so the prior int64 clamp (EVM-C10) is no longer needed. This supersedes
	// review6 M8, whose SafeAdd64 guard only mattered for the int64 accumulator.
	current := getGasReserve()
	current.Add(current, amount)
	sdk.StateSetObject(constants.GasReserveKey, current.String())
}

func deductGasReserve(amount *big.Int) {
	// RV-6 (RV re-verify): abort on underflow instead of clamping to 0. The
	// pre-fix clamp hid an overdraw: TrackReserveSpend still debited the full
	// gas estimate from Active("eth"), so when the estimate exceeded the reserve
	// the gap came out of user-attributed ETH (Active < User) and the last ETH
	// holders could not withdraw. Callers now verify reserve >= gasCost BEFORE
	// signing, so reaching a negative here is a contract bug, not a user input.
	current := getGasReserve()
	if current.Cmp(amount) < 0 {
		sdk.Abort("gas reserve underflow on deductGasReserve: reserve " +
			current.String() + " < gas cost " + amount.String())
	}
	current.Sub(current, amount)
	sdk.StateSetObject(constants.GasReserveKey, current.String())
}

func HandleUnmapFrom(params *TransferParams, vaultAddress [20]byte, chainId uint64) error {
	_, err := HandleUnmapFromStatus(params, vaultAddress, chainId)
	return err
}

// HandleUnmapFromStatus is HandleUnmapFrom returning the withdrawal's status,
// as unmapETH / unmapERC20 do: "issued:{nonce}" or "queued:{seq}" (the seq
// cancelQueuedWithdrawal takes).
func HandleUnmapFromStatus(params *TransferParams, vaultAddress [20]byte, chainId uint64) (status string, err error) {
	defer func() {
		if err != nil {
			status = ""
		}
	}()
	err = unmapFrom(params, vaultAddress, chainId, &status)
	return status, err
}

func unmapFrom(params *TransferParams, vaultAddress [20]byte, chainId uint64, status *string) error {
	if isPaused() {
		return ce.NewContractError(ce.ErrIntent, "contract is paused")
	}
	env := sdk.GetEnv()
	if err := checkAuth(env); err != nil {
		return err
	}
	caller := env.Caller.String()

	amount, ok := new(big.Int).SetString(params.Amount, 10)
	if !ok || amount.Sign() <= 0 {
		return ce.NewContractError(ce.ErrInput, "invalid amount")
	}
	if params.Asset == constants.NativeAsset && amount.Cmp(big.NewInt(constants.MinETHWithdrawal)) < 0 {
		return ce.NewContractError(ce.ErrIntent, "below minimum ETH withdrawal")
	}
	// Validate ALL inputs BEFORE any state mutations
	toAddr, err := crypto.HexToAddress(params.To)
	if err != nil {
		return ce.Prepend(err, "destination address")
	}
	// review2 #44: refuse the zero address (TSS-signed burn).
	if toAddr == ([20]byte{}) {
		return ce.NewContractError(ce.ErrInput, "refusing withdrawal to zero address")
	}
	if err := refuseVaultDestination(toAddr, vaultAddress, params.Asset != constants.NativeAsset); err != nil {
		return err
	}

	q := QueuedWithdrawal{From: params.From, To: params.To, Amount: amount, Payout: isPayout(env, "", false)}
	userDebit := new(big.Int).Set(amount)
	if params.Asset != constants.NativeAsset {
		if params.TokenAddress == "" {
			return ce.NewContractError(ce.ErrInput, "token_address required")
		}
		if params.GasLimit != 0 {
			return errTokenGasLimit
		}
		tokenAddr, terr := crypto.HexToAddress(params.TokenAddress)
		if terr != nil {
			return ce.Prepend(terr, "token_address")
		}
		// W4 Cluster B CRIT #6 Site 10: token registry keyed by (chainId, addr).
		tokenInfo := getTokenInfo(chainId, tokenAddr)
		if tokenInfo == nil {
			return ErrInvalidToken
		}
		// RV-1 (RV re-verify): bind the DEBITED asset to the WITHDRAWN token.
		// Pre-fix this path debited params.Asset (free-form) but signed a
		// transfer of params.TokenAddress, so a caller with allowance on a cheap
		// asset could drain an expensive token. (Also closes E1 on this path.)
		if params.Asset != tokenInfo.Symbol {
			return ce.NewContractError(ce.ErrInput, "asset does not match the token's registered symbol")
		}
		if toAddr == tokenAddr {
			return errTokenDestination
		}
		if amount.Cmp(big.NewInt(tokenInfo.MinWithdrawal)) < 0 {
			return ce.NewContractError(ce.ErrIntent, "below minimum withdrawal for this token")
		}
		maxFee, merr := optionalMaxFee(params.MaxFee)
		if merr != nil {
			return merr
		}
		if maxFee != nil && !q.Payout {
			if ferr := failFastOverTokenCap(tokenInfo.GasLimit, maxFee); ferr != nil {
				return ferr
			}
		}
		q.Asset, q.TokenAddress = tokenInfo.Symbol, params.TokenAddress
		q.RevertFee, q.GasLimit, q.MaxFee = big.NewInt(tokenInfo.RevertFee), tokenInfo.GasLimit, maxFee
	} else {
		// W4 Cluster C CRIT #7: the owner pays the L1 fee (amount + fee), never
		// the vault. RP-4: no gas-reserve floor; the reserve is not touched.
		gas, gerr := ethGasLimit(params.GasLimit)
		if gerr != nil {
			return gerr
		}
		if q.Payout && params.GasLimit > constants.MaxPayoutGasLimit {
			return ce.NewContractError(ce.ErrInput, "a payout's gas_limit must be at most "+strconv.FormatUint(constants.MaxPayoutGasLimit, 10))
		}
		feeCap, ffErr := ethFeeCap(params.MaxFee, gas)
		if ffErr != nil {
			return ffErr
		}
		var authorized *big.Int
		if q.Payout {
			// A contract spender's withdrawal is a payout (payoutETHFee at issue).
			if params.MaxFee != "" {
				authorized = new(big.Int).Set(feeCap)
			}
			if fee := payoutETHFee(gas, vaultAddress); fee != nil {
				if fee.Cmp(feeCap) > 0 {
					return ce.NewContractError(ce.ErrInput, "fee exceeds max_fee")
				}
				// A netted fee is exact; a fee on top keeps its cap (the unused
				// part goes back at issue), so a rise while it waits within the
				// cap does not send it back.
				if params.DeductFee {
					feeCap = fee
				}
			}
		} else {
			if ferr := failFastOverCap(gas, feeCap); ferr != nil {
				return ferr
			}
			// EVM-QCAP-1: a narrowed fee keeps the authorized limit as MaxFee. A
			// spender's withdrawal is never charged later (ChargeRise false): the
			// owner's allowance covered only this debit, so a fee on top that rose
			// while it waited is refunded; a netted fee (DeductFee) can rise within
			// MaxFee.
			if fee := immediateETHFee(gas, vaultAddress); fee != nil && fee.Cmp(feeCap) < 0 {
				authorized, feeCap = feeCap, fee
			}
		}
		if params.DeductFee {
			if amount.Cmp(feeCap) <= 0 {
				return ce.NewContractError(ce.ErrIntent, "amount does not cover the L1 fee cap")
			}
		} else {
			userDebit.Add(amount, feeCap)
		}
		q.Asset, q.FeeCap, q.MaxFee, q.DeductFee, q.GasLimit = constants.NativeAsset, feeCap, authorized, params.DeductFee, gas
	}
	// The proving fee is the owner's too, on top of the debit.
	proofFee := ProofFee(q.Asset)
	ownerDebit := new(big.Int).Add(userDebit, proofFee)
	if GetBalance(params.From, q.Asset).Cmp(ownerDebit) < 0 {
		return ce.NewContractError(ce.ErrBalance, "insufficient balance in owner account")
	}
	// The spender's authorization must cover the FULL owner debit (value +
	// fee authorization + proving fee), same as the BTC baseline.
	allowance := GetAllowance(params.From, caller, q.Asset)
	if allowance.Cmp(ownerDebit) < 0 {
		return ce.NewContractError(ce.ErrBalance, "insufficient allowance for amount plus fee")
	}

	// All validation passed — now mutate state
	if !DecBalance(params.From, q.Asset, userDebit) {
		return ce.NewContractError(ce.ErrBalance, "insufficient balance in owner account")
	}
	if err := chargeWithdrawalProofFee(params.From, q.Asset, proofFee); err != nil {
		return err
	}
	SetAllowance(params.From, caller, q.Asset, new(big.Int).Sub(allowance, ownerDebit))
	TrackWithdrawal(q.Asset, userDebit)
	q.Debit = userDebit
	*status, err = submitWithdrawal(q, vaultAddress, chainId)
	return err
}

func HandleIncreaseAllowance(params *AllowanceParams) error {
	if isPaused() {
		return ce.NewContractError(ce.ErrIntent, "contract is paused")
	}
	env := sdk.GetEnv()
	if err := checkAuth(env); err != nil {
		return err
	}
	caller := env.Caller.String()

	amount, ok := new(big.Int).SetString(params.Amount, 10)
	if !ok || amount.Sign() <= 0 {
		return ce.NewContractError(ce.ErrInput, "invalid amount")
	}

	// E1 (RV re-verify): reject free-form assets that would inject ledger keys.
	if err := requireAllowedAsset(params.Asset); err != nil {
		return err
	}
	// ALLOW-1: the spender must be a Magi identity (see constants.AllowanceDelimiter).
	if err := requireValidSpender(params.Spender); err != nil {
		return err
	}

	current := GetAllowance(caller, params.Spender, params.Asset)
	SetAllowance(caller, params.Spender, params.Asset, new(big.Int).Add(current, amount))
	return nil
}

func HandleDecreaseAllowance(params *AllowanceParams) error {
	if isPaused() {
		return ce.NewContractError(ce.ErrIntent, "contract is paused")
	}
	env := sdk.GetEnv()
	if err := checkAuth(env); err != nil {
		return err
	}
	caller := env.Caller.String()

	amount, ok := new(big.Int).SetString(params.Amount, 10)
	if !ok || amount.Sign() <= 0 {
		return ce.NewContractError(ce.ErrInput, "invalid amount")
	}

	// E1 (RV re-verify): reject free-form assets that would inject ledger keys.
	if err := requireAllowedAsset(params.Asset); err != nil {
		return err
	}
	// ALLOW-1: the spender must be a Magi identity (see constants.AllowanceDelimiter).
	if err := requireValidSpender(params.Spender); err != nil {
		return err
	}

	current := GetAllowance(caller, params.Spender, params.Asset)
	newVal := new(big.Int).Sub(current, amount)
	if newVal.Sign() < 0 {
		newVal.SetInt64(0)
	}
	SetAllowance(caller, params.Spender, params.Asset, newVal)
	return nil
}

// HandleReplaceWithdrawal — W4 Cluster E CRIT #27 + HIGH #26:
//   - now returns error (was void with mid-flow sdk.Revert pre-fix);
//   - assertNotPaused gate (CRIT #27 pause-guard gap closure);
//   - HexToAddress error propagated instead of silent 0x0 (HIGH #26).
func HandleReplaceWithdrawal(vaultAddress [20]byte, chainId uint64) error {
	if isPaused() {
		return errors.New("contract is paused")
	}
	rwEnv := sdk.GetEnv()
	confirmedNonce := GetConfirmedNonce()
	ps := GetPendingSpend(confirmedNonce)
	if ps == nil {
		return ce.NewContractError(ce.ErrIntent, "no pending withdrawal to replace", "replaceWithdrawal")
	}
	if ps.Rolled {
		return ce.NewContractError(ce.ErrIntent, "the withdrawal is being rolled back (rollWithdrawal)", "replaceWithdrawal")
	}

	// MED-33 (M23-F16): rate-limit replaceWithdrawal so it cannot spam
	// unbounded TSS signing requests. Each call invokes sdk.TssSignKey; the
	// propose/execute timelock only governs the first hop, so once a proposal
	// is executable nothing stopped re-running it every block to burn TSS
	// resources. Reject if fewer than ReplaceWithdrawalCooldown blocks have
	// elapsed since the last replace. The cooldown is recorded only after the
	// signing succeeds (below), so a reverted attempt does not start the clock.
	//
	// round3 C-SM3: the cooldown is keyed PER confirmed-head nonce
	// ("rwlast-{confirmedNonce}") so it cannot bleed across distinct withdrawal
	// lifecycles. Each new withdrawal (a higher confirmedNonce) reads a fresh
	// empty key, so its FIRST fee-bump is never blocked by an unrelated prior
	// withdrawal's replace clock. No reset bookkeeping is needed.
	cooldownKey := replaceCooldownKey(ps, confirmedNonce)
	if last := sdk.StateGetObject(cooldownKey); last != nil {
		lastH, _ := strconv.ParseUint(*last, 10, 64)
		if rwEnv.BlockHeight < lastH+constants.ReplaceWithdrawalCooldown {
			return errors.New("replaceWithdrawal: cooldown not elapsed since last replace")
		}
	}

	// Rebuild with 2x gas
	header := blocklist.GetHeader(blocklist.GetLastHeight())
	if header == nil {
		return ce.NewContractError(ce.ErrInitialization, "no headers", "replaceWithdrawal")
	}

	// review6 L1/X3 (adversarial-review correction): HandleReplaceWithdrawal
	// was the 5th gas-fee site the audit's "four sites" missed. Route the
	// (3x baseFee + tip) calculation through the same overflow-checked
	// helper used in HandleUnmapETH / HandleUnmapERC20 / HandleUnmapFrom.
	// Dormant after H2 closed the oracle-fed-header surface, but the
	// arithmetic should still be bounded for defense-in-depth.
	// review2 HIGH #16: replaceWithdrawal re-prices at 3x base fee. The cap goes
	// through the checked helper (resignFees) so an extreme base fee can't wrap
	// uint64 into a tiny gasFeeCap and sign an under-priced replacement. No fee
	// is charged here — the reserve was deducted at the original unmap.
	gasUnits := ETHGasLimit(ps.GasLimit)
	if ps.Asset != constants.NativeAsset {
		gasUnits = TokenGasLimit(ps.GasLimit)
	}
	gasTipCap, gasFeeCap, feeErr := resignFees(ps, gasUnits, header.BaseFeePerGas)
	if feeErr != nil {
		return ce.NewContractError(ce.ErrArithmetic, "gas fee cap overflow", "replaceWithdrawal")
	}

	// HIGH #26: surface destination-address parse errors instead of silently
	// signing a tx to the zero address.
	toAddr, herr := crypto.HexToAddress(ps.To)
	if herr != nil {
		return errors.New("pending spend destination parse failed: " + herr.Error())
	}

	var unsigned []byte
	if ps.Asset == "eth" {
		// big.Int/wei: ps.Amount is already wei.
		unsigned = BuildETHWithdrawalTxGas(chainId, confirmedNonce, gasTipCap, gasFeeCap, toAddr, ps.Amount, ps.GasLimit)
	} else {
		tokenAddr, terr := crypto.HexToAddress(ps.TokenAddress)
		if terr != nil {
			return errors.New("pending spend token address parse failed: " + terr.Error())
		}
		unsigned = BuildERC20WithdrawalTxGas(chainId, confirmedNonce, gasTipCap, gasFeeCap, tokenAddr, toAddr, ps.Amount, ps.GasLimit)
	}

	// A24: a key that is not active is never signed with (the host drops the
	// request silently), and the replacement would then stand unsigned.
	if err := requireSpendKey(ps); err != nil {
		return err
	}
	if err := chargeResignGas(ps, gasUnits, gasFeeCap); err != nil {
		return err
	}
	sighash := ComputeSighash(unsigned)
	sdk.TssSignKey(spendKeyName(ps), sighash)

	// MED-33 (M23-F16): record the block of this successful replace so the
	// cooldown gate above can rate-limit the next one. round3 C-SM3: written
	// under the per-nonce key so the clock is scoped to THIS withdrawal.
	sdk.StateSetObject(cooldownKey, strconv.FormatUint(rwEnv.BlockHeight, 10))
	// Update pending spend with new signed TX
	ps.UnsignedTxHex = hex.EncodeToString(unsigned)
	StorePendingSpend(*ps)
	return nil
}

// HandleClearNonce — W4 Cluster E CRIT #27 (B-E-4 + S-E-v17-2):
//   - takes an L1ProofOfDrop so the proof field is reachable from the
//     propose/execute payload (pre-fix the wasmexport ignored its
//     input entirely with `_ *string`);
//   - assertNotPaused gate (CRIT #27);
//   - returns error instead of mid-flow sdk.Revert.
//
// refundDroppedWithdrawal makes the withdrawer whole for a PendingSpend
// whose L1 tx has been PROVEN dropped (verifyL1ProofOfDrop passed): the tx
// never executed, so NOTHING left custody. Shared by all three escape
// hatches (clearNonce / expireWithdrawal / cancelMyWithdrawal).
//
//   - ETH: the user paid ps.Amount + ps.GasCost (L1 value + prepaid fee) at
//     unmap — refund both, and restore Active/User by the same total.
//   - ERC-20: the user paid ps.Amount in tokens (refund + restore token
//     supply) and the gas reserve was charged ps.GasCost — the miner was
//     never paid, so restore the reserve and its Active("eth") booking.
//
// Contrast with HandleConfirmSpend's reverted-receipt branch, where the tx
// mined and the gas WAS paid: there only ps.Amount comes back.
// big.Int/wei: IncBalance and the supply adds cannot overflow, so the
// refund cannot fail and "state advanced => user was refunded" holds
// unconditionally (review6 X2's hard-fail guard is unnecessary here).
func refundDroppedWithdrawal(ps *PendingSpend, chainId uint64) {
	// Reached only from confirmSpend's D3 branch: the roll (a 0-value vault
	// self-transfer at this nonce) mined, so the withdrawal never can. The tx
	// VALUE comes back, not the gas: the prepaid gas paid for the roll (E9:
	// refunding gas the vault spent is a drain). The proven-revert paths
	// (clearNonce, cancelMyWithdrawal, expireWithdrawal, confirmSpend's revert
	// branch) use refundRevertedWithdrawal.
	refund := new(big.Int).Set(ps.Amount)
	// OPTION-2: a contract's payout that never reached L1 (a roll spent its
	// nonce, so it can never mine) is sent again to the same address rather
	// than swapped back (THORChain LackSigning reschedules an unsent outbound).
	if resendPayout(ps, chainId) {
		return
	}
	sup := GetSupply(ps.Asset)
	sup.Active.Add(sup.Active, refund)
	sup.User.Add(sup.User, refund)
	SetSupply(ps.Asset, sup)
	bookSpendRefund(ps, refund)
	// A payout of a swap paid from Hive or Bitcoin goes back to its sender
	// there, or is held for them (payoutreturn.go): never to a Magi balance.
	if ps.ReturnAsset != "" {
		returnPayoutToSender(ps, refund)
		return
	}
	creditWithdrawalRefund(ps.From, ps.To, ps.refundAccount(), ps.Asset, refund, false)
}

// refundRevertedWithdrawal refunds a withdrawal whose L1 transaction is proven
// to have mined and reverted: confirmSpend's revert branch, and the
// reverted-receipt drop proof that clearNonce, cancelMyWithdrawal and
// expireWithdrawal take (N-01: those skipped the revert fee, so a withdrawer
// who submitted the proof before the relayer's confirmSpend kept it). The value
// only comes back, the gas was spent; an ERC-20 withdrawal keeps its token's
// revert fee (snapshotted at request, USDC-1) out of the refund, so a
// deliberately reverting withdrawal is not free while the ETH reserve pays its
// gas. The fee goes to RevertFeeRecipient, the operator who funds the reserve,
// not the contract owner (A35). Both are user-attributed balances.
func refundRevertedWithdrawal(ps *PendingSpend) {
	refund := new(big.Int).Set(ps.Amount)
	if ps.Asset != constants.NativeAsset && ps.RevertFee != nil && ps.RevertFee.Sign() > 0 {
		fee := minBig(ps.RevertFee, refund)
		refund.Sub(refund, fee)
		IncBalance(constants.RevertFeeRecipient, ps.Asset, fee)
		sdk.Log("revertfee|n=" + strconv.FormatUint(ps.Nonce, 10) + "|a=" + ps.Asset + "|v=" + fee.String() + "|to=" + constants.RevertFeeRecipient)
	}
	sup := GetSupply(ps.Asset)
	sup.Active.Add(sup.Active, ps.Amount)
	sup.User.Add(sup.User, ps.Amount)
	SetSupply(ps.Asset, sup)
	bookSpendRefund(ps, ps.Amount)
	// A payout of a swap paid from Hive goes back to its sender there, or is
	// held for them (payoutreturn.go): never to a Magi balance.
	if ps.ReturnAsset != "" {
		returnPayoutToSender(ps, refund)
		return
	}
	creditWithdrawalRefund(ps.From, ps.To, ps.refundAccount(), ps.Asset, refund, true)
}

func HandleClearNonce(chainId uint64, proof L1ProofOfDrop) error {
	if isPaused() {
		return ce.NewContractError(ce.ErrInitialization, "contract is paused")
	}
	confirmedNonce := GetConfirmedNonce()
	ps := GetPendingSpend(confirmedNonce)
	if ps == nil {
		return ce.NewContractError(ce.ErrTransaction, "no pending nonce to clear", "clearNonce")
	}
	// A number can be used up on Ethereum without a
	// transaction of the vault's: no receipt proves this payment's end then, and the
	// later ones wait. A cleared theft report above its number shows it is spent. The
	// proposal names the number: the head may have moved on since.
	if proof.Type == L1ProofTypeTheftCleared {
		if g, ok := SpendGen(ps); ok {
			if acked, _ := theftAckedNonce(g.Generation); acked > ps.Nonce && proof.TxNonce == ps.Nonce {
				closeSubstitutedSpend(ps)
				return nil
			}
		}
		return ce.NewContractError(ce.ErrTransaction, "no cleared theft report shows that this number is spent", "clearNonce")
	}
	// L1-proof-of-drop gate: clearNonce previously had no proof anchor at
	// all. Verify the proof binds the cleared nonce to a reverted-receipt
	// or block-inclusion-without-tx event on L1.
	dg, err := verifyL1ProofOfDrop(&proof, ps, chainId)
	if err != nil {
		return ce.WrapContractError(ce.ErrTransaction, err, "L1ProofOfDrop verify failed")
	}
	// EVM-DROP-GAS-UNSETTLED-1: read before DeletePendingSpend clears them.
	settled := *ps
	userGas, tokenGasFee := spendGasShares(ps)

	// A24: no 0-value self-transfer is signed here. The proof (a reverted
	// receipt, the only type accepted) shows the nonce already spent on L1, so
	// such a transfer could never mine; it was a sign request for nothing, and
	// with the key not active the host dropped it silently.
	//
	// Proven-reverted refund (N-01): the value only (E9), less an ERC-20's
	// revert fee, as confirmSpend gives.
	refundRevertedWithdrawal(ps)
	// bug #8: NonceAdvance re-reads the PendingSpend and no-ops once it's
	// deleted, so advance BEFORE DeletePendingSpend (race-safe vs HandleExpireWithdrawal).
	NonceAdvance(ps, 1)
	// RP-11: do NOT reset the pending nonce here. Several withdrawals may be in
	// flight with signed txs at the following nonces; resetting would re-issue
	// those nonces. The head's nonce was consumed on L1 (the proof shows its tx
	// mined and reverted), so only the confirmed nonce moves.
	DeletePendingSpend(confirmedNonce)
	settleDroppedGas(&settled, userGas, tokenGasFee, dg)
	sdk.Log(
		"withdrawal_lifecycle " + `{"action":"clearNonce","nonce":` + strconv.FormatUint(
			confirmedNonce,
			10,
		) + `,"from":"` + ps.From + `","proof_type":"` + proof.Type + `"}`,
	)
	return nil
}

// HandleExpireWithdrawal — W4 Cluster E CRIT #26 (D-E-3). Permissionless after
// ps.BlockHeight + WithdrawalExpiryWindow. Pre-window callers MUST supply a
// proof; post-window opportunistic proof acceptable. Same NonceAdvance CAS.
func HandleExpireWithdrawal(nonce uint64, proof L1ProofOfDrop, chainId uint64) error {
	if isPaused() {
		return errors.New("contract is paused")
	}
	// F3a (restore review5): only the confirmed-head nonce is expirable. With
	// the single-outstanding-withdrawal invariant (HasPendingWithdrawal gates
	// new unmaps), the head is the only live PendingSpend; rejecting non-head
	// nonces prevents deleting a non-head entry without advancing the head.
	confirmedNonce := GetConfirmedNonce()
	if nonce != confirmedNonce {
		return errors.New("expireWithdrawal: target nonce is not the confirmed-nonce head")
	}
	ps := GetPendingSpend(confirmedNonce)
	if ps == nil {
		return errors.New("no pending spend at nonce")
	}
	if ps.VaultAtQueue == "" || ps.VaultAtQueue == "0x0000000000000000000000000000000000000000" {
		return errors.New("legacy PendingSpend entry — clear via admin clearNonce/state procedure")
	}

	env := sdk.GetEnv()
	caller := env.Caller.String()
	isOriginalWithdrawer := ps.isWithdrawer(caller)
	expiryHeight := ps.BlockHeight + constants.WithdrawalExpiryWindow
	hasExpired := blocklist.GetLastHeight() >= expiryHeight

	// Pre-window: only the original withdrawer may early-cancel. Post-window:
	// anyone may expire (the window is the gate for WHO).
	if !hasExpired && !isOriginalWithdrawer {
		return errors.New("expireWithdrawal: window not elapsed and caller is not original withdrawer")
	}

	// F3b: an L1-proof-of-drop is MANDATORY in ALL cases — a refund is only
	// issued against cryptographic proof that the L1 withdrawal did NOT send
	// funds (type A: reverted receipt; type B: the nonce slot was consumed by
	// a different tx). Previously the post-window path skipped the proof
	// entirely, so a withdrawal that SUCCEEDED on L1 but whose confirmSpend
	// lagged could be refunded on L2 (double-spend). The window governs only
	// WHO may call, never WHETHER proof is required.
	//
	// A genuinely-stuck/never-broadcast withdrawal (vault nonce never
	// advanced) cannot produce a type-A/B proof and therefore cannot be
	// expired here; rollWithdrawal (D3) is its escape: it consumes slot N with
	// a 0-value self-transfer and refunds only once that has mined. A naive
	// "nonce-not-advanced" account proof is NOT safe: an in-flight tx can mine
	// after any proof block, reopening the double-spend.
	if proof.Type == "" {
		return errors.New("expireWithdrawal: L1-proof-of-drop is mandatory (proves the L1 tx did not execute)")
	}
	dg, err := verifyL1ProofOfDrop(&proof, ps, chainId)
	if err != nil {
		return errors.New("L1ProofOfDrop verify failed: " + err.Error())
	}
	// EVM-DROP-GAS-UNSETTLED-1: read before DeletePendingSpend clears them.
	settled := *ps
	userGas, tokenGasFee := spendGasShares(ps)

	// N-01: the proof is a reverted receipt, so this is the reverted refund,
	// revert fee included, as confirmSpend would give.
	refundRevertedWithdrawal(ps)
	// bug #8: advance BEFORE delete (NonceAdvance no-ops once PendingSpend gone).
	NonceAdvance(ps, 1)
	// RP-11: no pending-nonce reset (see HandleClearNonce).
	DeletePendingSpend(nonce)
	settleDroppedGas(&settled, userGas, tokenGasFee, dg)
	sdk.Log(
		"withdrawal_lifecycle " + `{"action":"expireWithdrawal","nonce":` + strconv.FormatUint(
			nonce,
			10,
		) + `,"from":"` + ps.From + `","caller":"` + caller + `","proof_type":"` + proof.Type + `"}`,
	)
	return nil
}

// HandleCancelMyWithdrawal — W4 Cluster E CRIT #26 companion. Only ps.From
// can call; proof MANDATORY.
func HandleCancelMyWithdrawal(nonce uint64, proof L1ProofOfDrop, chainId uint64) error {
	if isPaused() {
		return errors.New("contract is paused")
	}
	// SM-4 (round4, defense-in-depth): require nonce == confirmed-head, matching
	// the guard in HandleExpireWithdrawal (~:1316-1318). With the
	// single-outstanding-withdrawal invariant (HasPendingWithdrawal gates new
	// unmaps), the confirmed nonce is always the only live PendingSpend, so
	// this is a no-op in normal flow. It closes the parity gap: without it a
	// non-head nonce lookup would silently find nil (GetPendingSpend returns nil)
	// and return "no pending spend" rather than a clear "wrong nonce" error —
	// leaving future code that relaxes the invariant unprotected. Hard-fail
	// keeps the semantics explicit and auditable.
	confirmedNonce := GetConfirmedNonce()
	if nonce != confirmedNonce {
		return errors.New("cancelMyWithdrawal: target nonce is not the confirmed-nonce head")
	}
	ps := GetPendingSpend(nonce)
	if ps == nil {
		return errors.New("no pending spend at nonce")
	}
	env := sdk.GetEnv()
	if !ps.isWithdrawer(env.Caller.String()) {
		return errors.New("cancelMyWithdrawal: only the original withdrawer can cancel")
	}
	if proof.Type == "" {
		return errors.New("cancelMyWithdrawal: proof MANDATORY")
	}
	dg, err := verifyL1ProofOfDrop(&proof, ps, chainId)
	if err != nil {
		return errors.New("L1ProofOfDrop verify failed: " + err.Error())
	}
	// EVM-DROP-GAS-UNSETTLED-1: read before DeletePendingSpend clears them.
	settled := *ps
	userGas, tokenGasFee := spendGasShares(ps)
	// A24: no self-transfer is signed (see HandleClearNonce): the proven nonce
	// is already spent on L1.
	//
	// Proven-reverted refund (N-01): the value only (E9), less an ERC-20's
	// revert fee, as confirmSpend gives.
	refundRevertedWithdrawal(ps)
	// bug #8: advance BEFORE delete (NonceAdvance no-ops once PendingSpend gone).
	NonceAdvance(ps, 1)
	// RP-11: no pending-nonce reset (see HandleClearNonce).
	DeletePendingSpend(nonce)
	settleDroppedGas(&settled, userGas, tokenGasFee, dg)
	sdk.Log(
		"withdrawal_lifecycle " + `{"action":"cancelMyWithdrawal","nonce":` + strconv.FormatUint(
			nonce,
			10,
		) + `,"from":"` + ps.From + `","proof_type":"` + proof.Type + `"}`,
	)
	return nil
}

// HandleRollWithdrawal is the escape for a withdrawal that never mines (D3):
// TSS never signed it, nobody broadcast it, or it is priced out. The queue has
// one head, so such a withdrawal used to block every later one: the other
// escapes all need a Type-A proof, i.e. the withdrawal mined and reverted.
//
// Once the verified L1 chain is WithdrawalRollWindow blocks past the block the
// withdrawal was queued at, anyone may roll it: the TSS key signs a 0-value
// self-transfer from the vault at the withdrawal's nonce, which becomes the
// tx the bot broadcasts. Only one tx can mine at that nonce. If the withdrawal
// mines, confirmSpend settles it as usual; if the roll mines, confirmSpend
// refunds the value to the withdrawer. Nothing is refunded before an L1 proof
// of which one mined, so the roll cannot double-spend. Like replaceWithdrawal
// it can be repeated after ReplaceWithdrawalCooldown, to re-price the roll.
func HandleRollWithdrawal(nonce uint64, vaultAddress [20]byte, chainId uint64) error {
	if isPaused() {
		return ce.NewContractError(ce.ErrIntent, "contract is paused")
	}
	confirmedNonce := GetConfirmedNonce()
	if nonce != confirmedNonce {
		return errors.New("rollWithdrawal: target nonce is not the confirmed-nonce head")
	}
	ps := GetPendingSpend(confirmedNonce)
	if ps == nil {
		return errors.New("no pending spend at nonce")
	}
	snapshottedVault, err := crypto.HexToAddress(ps.VaultAtQueue)
	if err != nil || snapshottedVault == ([20]byte{}) {
		return errors.New("legacy PendingSpend entry — clear via admin clearNonce/state procedure")
	}
	// The roll must come from the address the withdrawal would spend from: the
	// active vault, or a superseded generation finishing its own in-flight
	// withdrawals (ROT-HALT-1).
	if _, ok := SpendGen(ps); vaultAddress != snapshottedVault && !ok {
		return errors.New("rollWithdrawal: the TSS key no longer holds the vault this withdrawal was queued from")
	}
	if err := requireSpendKey(ps); err != nil {
		return err
	}
	if last := blocklist.GetLastHeight(); last < ps.BlockHeight+constants.WithdrawalRollWindow {
		return errors.New("rollWithdrawal: the withdrawal was queued at L1 block " + strconv.FormatUint(ps.BlockHeight, 10) +
			"; it can be rolled from L1 block " + strconv.FormatUint(ps.BlockHeight+constants.WithdrawalRollWindow, 10))
	}
	env := sdk.GetEnv()
	cooldownKey := replaceCooldownKey(ps, confirmedNonce)
	if last := sdk.StateGetObject(cooldownKey); last != nil {
		lastH, _ := strconv.ParseUint(*last, 10, 64)
		if env.BlockHeight < lastH+constants.ReplaceWithdrawalCooldown {
			return errors.New("rollWithdrawal: cooldown not elapsed since the last re-sign")
		}
	}
	header, err := pricingHeader()
	if err != nil {
		return err
	}
	gas := rollGas(ps)
	gasTipCap, gasFeeCap, feeErr := resignFees(ps, gas, header.BaseFeePerGas)
	if feeErr != nil {
		return ce.NewContractError(ce.ErrArithmetic, "gas fee cap overflow", "rollWithdrawal")
	}
	unsigned := BuildETHWithdrawalTxGas(chainId, confirmedNonce, gasTipCap, gasFeeCap, snapshottedVault, big.NewInt(0), gas)
	if err := chargeResignGas(ps, gas, gasFeeCap); err != nil {
		return err
	}
	sdk.TssSignKey(spendKeyName(ps), ComputeSighash(unsigned))
	sdk.StateSetObject(cooldownKey, strconv.FormatUint(env.BlockHeight, 10))
	ps.Rolled = true
	ps.UnsignedTxHex = hex.EncodeToString(unsigned)
	StorePendingSpend(*ps)
	sdk.Log("withdrawal_lifecycle " + `{"action":"rollWithdrawal","nonce":` + strconv.FormatUint(confirmedNonce, 10) +
		`,"from":"` + ps.From + `","caller":"` + env.Caller.String() + `"}`)
	return nil
}

// HandleClearTestnetState — W4 Cluster E D-E-8 (chain-gated to testnet via
// is_testnet state-key sentinel; mainnet redirects unset / != "true" reject).
func HandleClearTestnetState() error {
	isTestnet := sdk.StateGetObject(constants.IsTestnetKey)
	if isTestnet == nil || *isTestnet != "true" {
		return errors.New("clearTestnetState: not a testnet contract")
	}
	// Clear pending spends, nonces, and observed-list within MaxBlockRetention*2.
	confirmed := GetConfirmedNonce()
	pending := GetPendingNonce()
	for n := confirmed; n <= pending; n++ {
		DeletePendingSpend(n)
	}
	sdk.StateDeleteObject(constants.NonceConfirmedKey)
	sdk.StateDeleteObject(constants.NoncePendingKey)
	// RP-11: the withdrawal queue too.
	qh, qt := QueueBounds()
	for seq := qh; seq < qt; seq++ {
		sdk.StateDeleteObject(queueKey(seq))
	}
	sdk.StateDeleteObject(constants.WithdrawQueueHeadKey)
	sdk.StateDeleteObject(constants.WithdrawQueueTailKey)
	// Observed-list cleanup window.
	lastH := blocklist.GetLastHeight()
	startH := uint64(0)
	if lastH > uint64(constants.MaxBlockRetention*2) {
		startH = lastH - uint64(constants.MaxBlockRetention*2)
	}
	for h := startH; h <= lastH; h++ {
		// M21-22: observed entries are now per-entry keys + a cleanup manifest,
		// not a single o-{height} blob; ClearObservedBlock deletes all of them.
		ClearObservedBlock(h)
	}
	sdk.Log(
		"clearTestnetState_executed " + `{"action":"clearTestnetState","block_height":` + strconv.FormatUint(
			lastH,
			10,
		) + `}`,
	)
	return nil
}

// verifyL1ProofOfDrop — W4 Cluster E D-E-4 LOCKED. Type A: receipt-trie MPT
// proof + status==0 + tx-trie bind + vault-sender ecrecover (sound). Type B
// (block_inclusion_without_tx) is DISABLED as of round3 H-SM2: its premise
// ("vault advanced past TxNonce ⇒ original tx dropped") is unsound (a SUCCEEDED
// withdrawal also advances the nonce) → double-spend. It runs the H-SM1
// vault-binding then unconditionally rejects; re-enabling requires a sound
// redefinition + team review (LOCKED D-E-4). Both: blocklist.GetHeader forces
// block to be ZK-anchored; proof.TxNonce == ps.Nonce.
// dropGas is what a reverted-receipt drop proof shows about the gas the
// withdrawal burned (EVM-DROP-GAS-UNSETTLED-1): the proven receipt's
// cumulative gas and the tx's effective price at its block, so the drop paths
// settle it as confirmSpend does.
type dropGas struct {
	cumulative, price, block, txIndex uint64
}

func verifyL1ProofOfDrop(proof *L1ProofOfDrop, ps *PendingSpend, chainId uint64) (*dropGas, error) {
	if proof == nil || ps == nil {
		return nil, errors.New("nil proof or pending spend")
	}
	if proof.TxNonce != ps.Nonce {
		return nil, errors.New("proof tx_nonce does not match pending spend nonce")
	}
	header := blocklist.GetHeader(proof.BlockHeight)
	if header == nil {
		return nil, errors.New("proof block not anchored")
	}
	switch proof.Type {
	case L1ProofTypeRevertedReceipt:
		// review6 H10: Type A now requires BOTH (a) a receipt-trie proof
		// showing status=0 at TxIndex AND (b) a tx-trie proof showing the
		// raw tx at the same TxIndex with parsed.Nonce == proof.TxNonce
		// AND parsed.From == ps.VaultAtQueue. Pre-fix, only (a) was checked
		// and proof.TxNonce was a user-supplied claim unbound to the proven
		// receipt — an attacker could prove ANY reverted receipt and claim
		// ANY nonce, double-spending withdrawals on every proof-required
		// path (clearNonce, cancelMyWithdrawal, pre-window expireWithdrawal).
		// Now the tx-trie proof cryptographically binds the nonce + sender
		// to the proven L1 slot, closing the forgery class.
		// EVM-T1: base64 proofs; the receipt and the tx are the proven leaves.
		proofBytes, err := base64.StdEncoding.DecodeString(proof.ReceiptProof)
		if err != nil {
			return nil, errors.New("receipt_proof is not base64")
		}
		receiptBytes, err := mpt.VerifyProof(
			header.ReceiptsRoot,
			mpt.RLPEncodeKey(proof.TxIndex),
			splitProofNodes(proofBytes),
		)
		if err != nil {
			return nil, errors.New("receipt proof verification failed")
		}
		// Parse status: receipt RLP first field after type-byte strip is status.
		data := receiptBytes
		if len(data) > 0 && data[0] <= 0x7f {
			data = data[1:]
		}
		items, err := rlp.DecodeList(data)
		if err != nil || len(items) < 1 {
			return nil, errors.New("malformed receipt")
		}
		if items[0].AsUint64() != 0 {
			return nil, errors.New("receipt status != 0 — tx not reverted")
		}
		// review6 H10: bind the proven receipt to the L1 tx via the
		// transactions trie at the SAME TxIndex. The raw tx carries the
		// nonce + sender; verifying it lets us reject forged proofs where
		// proof.TxNonce is decoupled from the proven L1 slot.
		txProofBytes, err := base64.StdEncoding.DecodeString(proof.TxProof)
		if err != nil || len(txProofBytes) == 0 {
			return nil, errors.New("Type A requires tx_proof (base64) for nonce binding")
		}
		txBytes, err := mpt.VerifyProof(header.TransactionsRoot, mpt.RLPEncodeKey(proof.TxIndex), splitProofNodes(txProofBytes))
		if err != nil {
			return nil, errors.New("tx proof verification failed")
		}
		parsed, err := parseTransaction(txBytes)
		if err != nil {
			return nil, errors.New("failed to parse proven tx: " + err.Error())
		}
		if chainId != 0 && parsed.ChainId != chainId {
			return nil, errors.New("proof tx chain id mismatch")
		}
		if parsed.Nonce != proof.TxNonce {
			return nil, errors.New("proven tx nonce does not match proof.tx_nonce — bind failed")
		}
		// Verify the proven tx originated from the snapshotted vault. Without
		// this, an attacker could prove a reverted receipt + a tx from any
		// OTHER address that happened to share TxIndex in some block — the
		// nonce would match by coincidence and the bind would silently pass.
		expectedVault := strings.ToLower(ps.VaultAtQueue)
		if !strings.HasPrefix(expectedVault, "0x") {
			expectedVault = "0x" + expectedVault
		}
		// DS-F1 (round4): switch to EcrecoverStrict (reject high-S) here and
		// at the Type-B mirror below. The vault binding does NOT dedup by sig
		// bytes, so a malleable-S replay could forge a second valid sender
		// binding from the same sig. Strict is the correct policy on every
		// withdrawal-proof surface; any genuinely-mined low-S tx passes
		// unchanged.
		sighash := computeTxSighash(txBytes, parsed)
		recoveryV := byte(27 + parsed.V)
		rPadded := padTo32(parsed.R)
		sPadded := padTo32(parsed.S)
		sender, err := crypto.EcrecoverStrict(sighash, recoveryV, rPadded, sPadded)
		if err != nil {
			return nil, errors.New("ecrecover on proven tx failed: " + err.Error())
		}
		senderHex := "0x" + hex.EncodeToString(sender[:])
		if !strings.EqualFold(senderHex, expectedVault) {
			return nil, errors.New("proven tx sender does not match vault-at-queue — wrong-vault proof")
		}
		// EVM-THEFT-FEE-SUBSTITUTION-BLIND-1: the reverted tx at the nonce must be
		// this withdrawal (or, rolled, its 0-value roll) within the gas terms the
		// bridge signed. Anything else is not a drop of this spend: it is left
		// for confirmSpend, which sets the theft halt (the drop path used to
		// accept any vault-signed reverted tx at the nonce).
		psTo, _ := crypto.HexToAddress(ps.To)
		vaultAddr, _ := crypto.HexToAddress(ps.VaultAtQueue)
		if ps.Rolled && parsed.To == vaultAddr && new(big.Int).SetBytes(parsed.Value).Sign() == 0 {
			if m := gasSubstitution(ps, parsed); m != nil {
				return nil, errors.New("proven tx is not a roll the bridge signed: " + m.Error())
			}
		} else if m := withdrawalContentMismatch(ps, parsed, psTo); m != nil {
			return nil, errors.New("proven tx is not this withdrawal: " + m.Error())
		}
		cumulative, _ := receiptCumulativeGas(receiptBytes)
		return &dropGas{cumulative: cumulative, price: effectiveGasPrice(parsed, header.BaseFeePerGas),
			block: proof.BlockHeight, txIndex: proof.TxIndex}, nil
	case L1ProofTypeBlockInclusion:
		txBytes, err := hex.DecodeString(proof.TxAtIndexHex)
		if err != nil {
			return nil, errors.New("invalid tx_at_index_hex")
		}
		proofBytes, err := hex.DecodeString(proof.TxProofHex)
		if err != nil {
			return nil, errors.New("invalid tx_proof_hex")
		}
		proven, err := mpt.VerifyProof(
			header.TransactionsRoot,
			mpt.RLPEncodeKey(proof.TxIndex),
			splitProofNodes(proofBytes),
		)
		if err != nil {
			return nil, errors.New("tx proof verification failed")
		}
		if !bytesEqual(proven, txBytes) {
			return nil, errors.New("tx does not match proof")
		}
		parsed, err := parseTransaction(txBytes)
		if err != nil {
			return nil, errors.New("failed to parse proven tx: " + err.Error())
		}
		if chainId != 0 && parsed.ChainId != chainId {
			return nil, errors.New("proof tx chain id mismatch")
		}
		if parsed.Nonce <= proof.TxNonce {
			return nil, errors.New("proof tx nonce does not exceed cleared nonce — vault has not advanced")
		}
		// round3 H-SM1 (HIGH, double-spend): Type B previously returned nil here
		// with NO vault-sender binding — the sibling gap H10 closed on Type A.
		// Without this, ANY tx from ANY address sitting at some TxIndex of a
		// ZK-anchored block with nonce > ps.Nonce would pass, forging a drop.
		// Mirror the Type-A hardening (above ~1556-1571): ecrecover the proven
		// tx's sender and require it equals the snapshotted vault-at-queue.
		// DS-F1 (round4): EcrecoverStrict (mirror Type-A fix above); no sig-byte
		// dedup here, so high-S acceptance opens a malleable-S vault-bind bypass.
		expectedVault := strings.ToLower(ps.VaultAtQueue)
		if !strings.HasPrefix(expectedVault, "0x") {
			expectedVault = "0x" + expectedVault
		}
		sighash := computeTxSighash(txBytes, parsed)
		recoveryV := byte(27 + parsed.V)
		rPadded := padTo32(parsed.R)
		sPadded := padTo32(parsed.S)
		sender, err := crypto.EcrecoverStrict(sighash, recoveryV, rPadded, sPadded)
		if err != nil {
			return nil, errors.New("ecrecover on proven tx failed: " + err.Error())
		}
		senderHex := "0x" + hex.EncodeToString(sender[:])
		if !strings.EqualFold(senderHex, expectedVault) {
			return nil, errors.New("proven tx sender does not match vault-at-queue — wrong-vault proof")
		}
		// round3 H-SM2 (HIGH, double-spend, LOCKED-DESIGN D-E-4): even with the
		// H-SM1 vault binding above, Type B's PREMISE is unsound. EVM nonces are
		// strictly sequential, so the vault landing a tx at nonce > ps.Nonce only
		// proves nonce ps.Nonce was CONSUMED — it does NOT distinguish (a) the
		// original withdrawal tx mining successfully (recipient PAID on L1) from
		// (b) a same-nonce replacement. A SUCCEEDED withdrawal therefore satisfies
		// "a later nonce exists", letting the withdrawer (cancelMyWithdrawal /
		// post-window expireWithdrawal) collect an L2 refund BEFORE confirmSpend
		// lands → double-spend.
		//
		// A provably-sound conservative fix (prove the tx mined AT nonce ps.Nonce
		// is NOT the withdrawal payout) is NOT achievable surgically in this proof
		// shape: under the drop premise there is no tx at nonce ps.Nonce to point
		// at, and Type B's `parsed` tx is at a HIGHER nonce — a receipt check on it
		// would prove nothing about whether nonce ps.Nonce paid out. Redefining the
		// proof to carry the tx-at-nonce-N + a non-payment receipt is a full
		// semantic + wire-format change to a LOCKED design (D-E-4) that requires
		// team review. Until then, GATE/DISABLE Type B as the safe default. Type A
		// (reverted-receipt at nonce N, vault-bound) + the expiry window still
		// provide drop-recovery. The H-SM1 binding above is retained (runs first,
		// no dead code) so a future sound redefinition starts already hardened.
		return nil, errors.New("Type-B (block_inclusion_without_tx) drop-proof is disabled pending team review (H-SM2: a higher-nonce tx does not prove the tx at the cleared nonce was dropped rather than paid out — double-spend). Use Type-A (reverted_receipt) or the expiry window.")
	default:
		return nil, errors.New("unknown L1ProofOfDrop type: " + proof.Type)
	}
}

// ConfirmSpendSchemaJSON — W4 Cluster E CRIT #5 (D-E-1) canonical wire
// schema for the ConfirmSpendRequest payload (8 top-level fields; version 2
// since EVM-T1 dropped tx_hex/receipt_hex and moved the proofs to base64).
const ConfirmSpendSchemaJSON = `{"version":2,"type":"ConfirmSpendRequest","fields":[` +
	`{"name":"block_height","type":"uint64"},` +
	`{"name":"tx_index","type":"uint64"},` +
	`{"name":"tx_proof","type":"base64"},` +
	`{"name":"receipt_proof","type":"base64"},` +
	`{"name":"intent_nonce","type":"uint64"},` +
	`{"name":"intent_to","type":"string"},` +
	`{"name":"intent_amount","type":"string"},` +
	`{"name":"intent_asset","type":"string"}` +
	`]}`

// replaceCooldownKey is the replace/roll cooldown record of the active
// generation's withdrawal at nonce. A01: each generation's address counts its
// nonces from 0, so generation N > 0 keys it by generation too; generation 0
// keeps the original key.
func replaceCooldownKey(ps *PendingSpend, nonce uint64) string {
	gen := uint32(0)
	if g, ok := SpendGen(ps); ok {
		gen = g.Generation
	} else if v, ok := ActiveVault(); ok {
		gen = v.Generation
	}
	if gen > 0 {
		return constants.ReplaceWithdrawalLastKey + strconv.FormatUint(uint64(gen), 10) +
			constants.DirPathDelimiter + strconv.FormatUint(nonce, 10)
	}
	return constants.ReplaceWithdrawalLastKey + strconv.FormatUint(nonce, 10)
}

// withdrawalContentMismatch reports why parsedTx is not the pending spend ps
// (destination, amount, token, calldata), or nil when it is. The checks are the
// ones confirmSpend always made, moved here unchanged.
func withdrawalContentMismatch(ps *PendingSpend, parsedTx *ParsedTx, psTo [20]byte) error {
	if err := gasSubstitution(ps, parsedTx); err != nil {
		return err
	}
	if ps.Asset == "eth" {
		if parsedTx.To != psTo {
			return ce.NewContractError(ce.ErrTransaction, "tx destination does not match pending spend")
		}
		// big.Int/wei: both the L1 tx value and ps.Amount are full wei.
		txAmountWei := new(big.Int).SetBytes(parsedTx.Value)
		if txAmountWei.Cmp(ps.Amount) != 0 {
			return ce.NewContractError(ce.ErrTransaction, "tx amount does not match pending spend")
		}
	} else {
		// ERC-20: tx.to is the token contract, value is 0, calldata is transfer(recipient, amount).
		tokenAddr, err := crypto.HexToAddress(ps.TokenAddress)
		if err != nil {
			return ce.Prepend(err, "pending spend token address")
		}
		if parsedTx.To != tokenAddr {
			return ce.NewContractError(ce.ErrTransaction, "tx token contract does not match pending spend")
		}
		if new(big.Int).SetBytes(parsedTx.Value).Sign() != 0 {
			return ce.NewContractError(ce.ErrTransaction, "erc20 tx must have zero value")
		}
		if len(parsedTx.Data) != 68 {
			return ce.NewContractError(ce.ErrTransaction, "erc20 calldata must be 68 bytes")
		}
		if !bytesEqual(parsedTx.Data[0:4], abi.TransferSelector) {
			return ce.NewContractError(ce.ErrTransaction, "erc20 calldata selector mismatch")
		}
		// First 12 bytes of address slot must be zero (left-padded address).
		for _, b := range parsedTx.Data[4:16] {
			if b != 0 {
				return ce.NewContractError(ce.ErrTransaction, "erc20 recipient padding non-zero")
			}
		}
		if !bytesEqual(parsedTx.Data[16:36], psTo[:]) {
			return ce.NewContractError(ce.ErrTransaction, "erc20 recipient does not match pending spend")
		}
		callAmount := new(big.Int).SetBytes(parsedTx.Data[36:68])
		if callAmount.Cmp(ps.Amount) != 0 {
			return ce.NewContractError(ce.ErrTransaction, "erc20 amount does not match pending spend")
		}
	}
	return nil
}

// settleRollGas (EVM-ROLL-GAS-UNSETTLED-1, row 72): a mined roll used to refund
// the withdrawal's value only and settle no gas, so the prepaid gas was kept
// whole as spent: refunded to no one when the roll cost less (the common case,
// the unused part sat in the vault outside Active), and never reconciled when
// it cost more. A roll is a 0-value transfer from the vault to itself with no
// calldata, so its gas is exactly ETHTransferGas (rollGas counts a vault with a
// backup's code at its limit, never less than it used), at the price the verified
// header and the signed fee fields give (effectiveGasPrice). It is settled like
// any mined withdrawal (settleWithdrawalGas: the withdrawer, then the reserve
// for what it fronted, gets the unused part back; the generation books it). The
// real cost of the roll stays spent; only gas the vault never burned returns,
// so it is not the E9 drain (refunding gas the vault DID spend).
func settleRollGas(ps *PendingSpend, parsedTx *ParsedTx, baseFee uint64) {
	price := effectiveGasPrice(parsedTx, baseFee)
	if price != 0 && ps.GasCost != nil && ps.GasCost.Sign() > 0 {
		userGas, tokenGasFee := spendGasShares(ps)
		settleWithdrawalGas(&gasSettle{Nonce: ps.Nonce, RefundTo: ps.refundAccount(), Asset: ps.Asset, Vault: ps.VaultAtQueue,
			GasCost: ps.GasCost, UserGas: userGas, TokenGasFee: tokenGasFee, Price: price}, rollGas(ps))
	}
	clearSpendGasShares(ps.Nonce)
}

// rollGas is the gas of ps's roll: a transfer to the vault itself, which costs a little
// more where the vault carries its backup's code.
func rollGas(ps *PendingSpend) uint64 {
	if g, ok := SpendGen(ps); ok && firstNonce(g.Generation) > 0 {
		return constants.MinETHSweepGas
	}
	return constants.ETHTransferGas
}

// settleDroppedGas settles a reverted withdrawal's real gas when a drop path
// (cancelMyWithdrawal, expireWithdrawal, clearNonce) closes it, exactly as
// confirmSpend's reverted branch does (EVM-FEE-1): the withdrawer gets back the
// unused part of what they prepaid, the reserve what it fronted. Before, the
// drop paths deleted the gas shares unsettled, so up to ~0.01 ETH per
// withdrawal stayed with nobody (EVM-DROP-GAS-UNSETTLED-1; the README promises
// the same refund as confirmSpend).
func settleDroppedGas(settled *PendingSpend, userGas, tokenGasFee *big.Int, dg *dropGas) {
	if dg == nil {
		return
	}
	finishWithdrawalGas(settled, userGas, tokenGasFee, dg.cumulative, dg.price, dg.block, dg.txIndex)
}
