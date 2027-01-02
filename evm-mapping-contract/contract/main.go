package main

// EVM Mapping Contract — Magi/VSC
// - must import sdk or build fails

import (
	"encoding/json"
	"evm-mapping-contract/contract/admin"
	"evm-mapping-contract/contract/constants"
	ce "evm-mapping-contract/contract/contracterrors"
	"evm-mapping-contract/contract/crypto"
	"evm-mapping-contract/contract/mapping"
	"evm-mapping-contract/sdk"
	"math/big"
	"slices"
	"strconv"
	"strings"
)

var NetworkMode string

func main() {}

// vault is the L1 address of the TSS primary key (A18); zero until keygen.
func vault() [20]byte {
	addr, _ := mapping.TssVaultAddress()
	return addr
}

func chainId() uint64 {
	data := sdk.StateGetObject(constants.ChainIdKey)
	if data == nil {
		return 1
	}
	v, _ := strconv.ParseUint(*data, 10, 64)
	return v
}

// checkAdmin / checkOwner — W4 Cluster C v20 §BD SERIOUS-3:
// these two functions MUST remain separate. checkOwner is called from
// the propose/execute dispatcher; the Hive L1 2-of-3 multisig is
// enforced BEFORE the call reaches the contract. checkAdmin is the
// legacy name kept for compile compatibility with prior touch-points.
func checkAdmin() {
	checkOwner()
}

// unmarshalParams is the canonical wasmexport unmarshal step.
// Pentest finding F2: every wasmexport in this file used to call
// json.Unmarshal and discard the error, which let garbage JSON
// silently produce a zero-valued struct that the handler then
// ran on. This helper aborts the contract with an ErrJson-tagged
// ContractError so callers can tell parse errors apart from
// business-logic errors.
func unmarshalParams(input *string, dest interface{}) {
	if input == nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrJson, "payload required"))
	}
	if err := json.Unmarshal([]byte(*input), dest); err != nil {
		ce.CustomAbort(ce.WrapContractError(ce.ErrJson, err))
	}
}

func checkOwner() {
	env := sdk.GetEnv()
	owner := sdk.GetEnvKey("contract.owner")
	if owner == nil || env.Caller.String() != *owner {
		ce.CustomAbort(ce.NewContractError(ce.ErrNoPermission, "owner required"))
	}
	requireOwnerActive(env)
}

// requireOwnerActive aborts unless the owner signed this transaction with active
// authority (A2). A posting-only signature also makes the owner the Caller, so
// comparing Caller to the owner alone let the owner's posting key, rather than
// the multisig on its active authority, propose, execute and cancel admin
// actions. The caller of this helper has already checked that Caller is the
// owner. Mirrors requireOwnerActive in the BTC mapping contract.
func requireOwnerActive(env sdk.Env) {
	if !slices.Contains(env.Sender.RequiredAuths, env.Caller) {
		ce.CustomAbort(
			ce.NewContractError(ce.ErrNoPermission, "owner action requires active authority (posting authority cannot authorize it)"),
		)
	}
}

// checkOracleAccount and the OracleAccountKey state slot were removed in
// review6 H2 (see blocklist/blocks.go for the rationale). They guarded an
// oracle-trusted addBlocks path that no longer exists — headers come
// exclusively from the ZK header-verifier contract now.

// assertNotPaused — wraps the dispatchAdmin business logic for every gate
// touched by the propose/execute migration per W1 §D-C-9.
func assertNotPaused() {
	if err := mapping.AssertNotPaused(); err != nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, err.Error()))
	}
}

// -----------------------------------------------------------------------------
// initContract — W4 Cluster C v21 SERIOUS-2 + NOTABLE-1.
// -----------------------------------------------------------------------------

type initContractParams struct {
	IsTestnet bool   `json:"is_testnet"`
	ChainId   uint64 `json:"chain_id"`
	// D6: optional first wiring. setVerifierContract and createKey carry the
	// 400K-block (~14 day) timelock, so a fresh bridge took two weeks to take
	// its first deposit. Nothing is held before init, so init may set them
	// once; every later change goes through propose/execute.
	VerifierContract string `json:"verifier_contract"`
	CreateKey        bool   `json:"create_key"`
}

//go:wasmexport initContract
func initContract(input *string) *string {
	if existing := sdk.StateGetObject(constants.InitMarkerKey); existing != nil && *existing == "1" {
		ce.CustomAbort(ce.NewContractError(ce.ErrInitialization, "contract already initialized"))
	}
	env := sdk.GetEnv()
	owner := sdk.GetEnvKey("contract.owner")
	if owner == nil || env.Caller.String() != *owner {
		ce.CustomAbort(ce.NewContractError(ce.ErrNoPermission, "initContract requires deployer"))
	}
	requireOwnerActive(env)
	var params initContractParams
	if input != nil && *input != "" {
		if err := json.Unmarshal([]byte(*input), &params); err != nil {
			ce.CustomAbort(ce.WrapContractError(ce.ErrJson, err, "initContract"))
		}
	}
	// RV-2 (RV re-verify): the bridge chainId must be set at init. The old
	// setChainId action was removed (df458b7, "set once via initContract") but
	// initContract never actually set it, so chainId() fell back to 1 forever —
	// every non-mainnet (e.g. Sepolia) deposit was rejected as a chain mismatch
	// and testnet withdrawals would have been signed as chain-1 txs. Require a
	// non-zero chain_id here; it is immutable afterwards (no other writer).
	if params.ChainId == 0 {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "initContract requires a non-zero chain_id"))
	}
	// A-1: the devnet_fasttimelock build (admin timelocks of a few blocks) is
	// a test fixture; it initializes only as a testnet bridge.
	if admin.FastTimelockBuild && !params.IsTestnet {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "this build has devnet timelocks (devnet_fasttimelock): initContract requires is_testnet"))
	}
	// A07: is_testnet unlocks clearTestnetState (wipes nonces, queue and observed
	// deposits). A bridge on Ethereum mainnet must never carry it.
	if params.IsTestnet && params.ChainId == 1 {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "is_testnet cannot be set on chain_id 1 (Ethereum mainnet)"))
	}
	sdk.StateSetObject(constants.ChainIdKey, strconv.FormatUint(params.ChainId, 10))
	// review6 H2: OracleAccountKey is no longer written at init — the
	// oracle-fed addBlocks path was removed; headers come from the ZK
	// header-verifier contract via setVerifierContract.
	if params.IsTestnet {
		sdk.StateSetObject("is_testnet", "true")
	}
	if params.VerifierContract != "" {
		sdk.StateSetObject(constants.VerifierContractIdKey, params.VerifierContract)
	}
	if params.CreateKey {
		createPrimaryKey()
	}
	// P2: the ETH withdrawal accumulator exists from the start, so no user's
	// withdrawal pays to create it (registerToken does the same per token).
	mapping.EnsureWithdrawAccumulator(constants.NativeAsset)
	sdk.StateSetObject(constants.InitMarkerKey, "1")
	return nil
}

// createPrimaryKey mints the next vault generation and requests its TSS key,
// whose address becomes the vault once the generation activates (A18, A01). On
// a fresh bridge that is generation 0, the "primary" key.
func createPrimaryKey() string {
	gen, name, err := mapping.MintNextGeneration(mapping.L1Height())
	if err != nil {
		ce.CustomAbort(err)
	}
	sdk.TssCreateKey(name, "ecdsa", 365)
	return "minted generation " + strconv.FormatUint(uint64(gen), 10) + ", key " + name + " (awaiting keygen)"
}

// renewVaultKeys renews every fund-holding generation's key that can be
// renewed, so a retiring generation's key cannot expire while it still holds
// funds (BTC D-2). A key that cannot be renewed is reported, not fatal.
func renewVaultKeys() string {
	names, skipped, err := mapping.RenewableVaultKeyNames()
	if err != nil {
		ce.CustomAbort(err)
	}
	for _, n := range names {
		sdk.TssRenewKey(n, 365)
	}
	out := "renewed keys: " + strings.Join(names, ",")
	if len(skipped) > 0 {
		sdk.Log("warn|renew-skipped|" + strings.Join(skipped, " "))
		out += "; skipped (unrenewable, fund-holding): " + strings.Join(skipped, " ")
	}
	return out
}

// checkOperator admits the owner or the appointed vault operator: the
// operational rotation ops an off-chain driver (the bot) calls. Mirrors the BTC
// contract's checkOperator, including its 18p fix.
func checkOperator() {
	env := sdk.GetEnv()
	caller := env.Caller.String()
	if owner := sdk.GetEnvKey("contract.owner"); owner != nil && caller == *owner {
		// 18p (BTC contract, 11-08): a posting-only signature also makes the
		// owner the Caller, so without this a posting key alone could drive
		// migrateVault, redriveSweep, retireVault and writeOffDust. checkOwner
		// already requires active authority on the same owner branch.
		requireOwnerActive(env)
		return
	}
	if op := sdk.StateGetObject(constants.VaultOperatorKey); op != nil && *op != "" && caller == *op {
		// The operator is usually a did:pkh identity (the bot), which has no
		// posting variant and never appears in a Hive tx's required_auths, so
		// requiring active authority unconditionally would break the operator
		// path. setVaultOperator also accepts a hive: account, and that one has
		// the same posting-key gap as the owner, so the check applies to hive:
		// operators only (as in the BTC contract).
		if strings.HasPrefix(*op, "hive:") && !slices.Contains(env.Sender.RequiredAuths, env.Caller) {
			ce.CustomAbort(ce.NewContractError(ce.ErrNoPermission, "vault operator action requires active authority (posting authority cannot authorize it)"))
		}
		return
	}
	ce.CustomAbort(ce.NewContractError(ce.ErrNoPermission, "action must be performed by the contract owner or the vault operator"))
}

// A01 rotation ceremony, owner-only and direct like the BTC contract's: the
// owner can trigger a rotation but not choose its key (activation needs the
// TSS ceremony's key, its verified check signature and a reshare), so a
// timelock would add delay and no safety. Not pause-gated: a rotation is the
// answer to a suspected key compromise.

//go:wasmexport createKey
func createKey(_ *string) *string {
	checkOwner()
	// NN#3: no new generation while a superseded one still holds funds.
	funded, err := mapping.AnyFundedSupersededGen()
	if err != nil {
		ce.CustomAbort(err)
	}
	if funded {
		ce.CustomAbort(ce.NewContractError(ce.ErrTransaction,
			"cannot create a new key while a superseded generation still holds funds; drain it (migrateVault) first (NN#3)"))
	}
	out := createPrimaryKey()
	return &out
}

//go:wasmexport activateKey
func activateKey(input *string) *string {
	checkOwner()
	var p struct {
		StrandSweep bool `json:"strand_sweep"`
	}
	if input != nil && *input != "" {
		ownerInput(input, &p)
	}
	// A queue left from before the rotation upgrade is counted a bounded walk
	// per call; the progress must persist, so this returns rather than aborts.
	if !mapping.StepQueuedDebitRecount() {
		out := "counting the withdrawal queue left from before the rotation upgrade (a bounded step per call): call activateKey again"
		return &out
	}
	activated, retired, had, err := mapping.ActivatePendingGeneration(mapping.L1Height(), p.StrandSweep)
	if err != nil {
		ce.CustomAbort(err)
	}
	out := "activated generation " + strconv.FormatUint(uint64(activated), 10)
	if had {
		out += "; generation " + strconv.FormatUint(uint64(retired), 10) + " now retiring"
	}
	sdk.Log("vaultactivate|g=" + strconv.FormatUint(uint64(activated), 10))
	return &out
}

//go:wasmexport discardPendingKey
func discardPendingKey(_ *string) *string {
	checkOwner()
	gen, err := mapping.DiscardPendingGeneration()
	if err != nil {
		ce.CustomAbort(err)
	}
	out := "discarded pending generation " + strconv.FormatUint(uint64(gen), 10)
	return &out
}

//go:wasmexport renewKey
func renewKey(_ *string) *string {
	checkOwner()
	out := renewVaultKeys()
	return &out
}

// setVaultOperator appoints (or, with an empty input, removes) the account that
// may call the operational rotation ops besides the owner.
//
//go:wasmexport setVaultOperator
func setVaultOperator(input *string) *string {
	checkOwner()
	op := ""
	if input != nil {
		op = strings.TrimSpace(*input)
	}
	if op == "" {
		sdk.StateDeleteObject(constants.VaultOperatorKey)
		return nil
	}
	if sdk.VerifyAddress(op) == string(sdk.AddressDomainUnknown) {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "setVaultOperator: invalid account \""+op+"\""))
	}
	sdk.StateSetObject(constants.VaultOperatorKey, op)
	return nil
}

//go:wasmexport vaultInfo
func vaultInfo(_ *string) *string {
	out := mapping.VaultInfoJSON()
	return &out
}

// A01 operational ops: the owner or the vault operator (the bot) drives them.
// They are pause-gated, as the BTC contract's: each authorizes a new signature
// or retires state. Settlement (confirmSweep) is not.

type migrateVaultParams struct {
	EthProof *mapping.AccountProof `json:"eth_proof"`
}

//go:wasmexport migrateVault
func migrateVault(input *string) *string {
	checkOperator()
	assertNotPaused()
	var p migrateVaultParams
	if input != nil && *input != "" {
		unmarshalParams(input, &p)
	}
	out, err := mapping.HandleMigrateVault(chainId(), p.EthProof)
	if err != nil {
		ce.CustomAbort(err)
	}
	return &out
}

// attachBackup: the new vault's key signs for the backup contract. Not pause-gated, as
// createKey and activateKey: no money is at its address.
//
//go:wasmexport attachBackup
func attachBackup(_ *string) *string {
	checkOperator()
	out, err := mapping.HandleAttachBackup(chainId())
	if err != nil {
		ce.CustomAbort(err)
	}
	return &out
}

// clearVaultBackup: the next new vault gets no backup (owner).
//
//go:wasmexport clearVaultBackup
func clearVaultBackup(_ *string) *string {
	checkOwner()
	mapping.ClearVaultBackup()
	return nil
}

//go:wasmexport confirmBackup
func confirmBackup(input *string) *string {
	var p mapping.AccountProof
	unmarshalParams(input, &p)
	out, err := mapping.HandleConfirmBackup(&p)
	if err != nil {
		ce.CustomAbort(err)
	}
	return &out
}

//go:wasmexport confirmSweep
func confirmSweep(input *string) *string {
	var req mapping.ConfirmSweepRequest
	unmarshalParams(input, &req)
	if err := mapping.HandleConfirmSweep(&req, chainId()); err != nil {
		ce.CustomAbort(ce.WrapContractError(ce.ErrInput, err))
	}
	return nil
}

type sweepIdParams struct {
	Gen   uint32 `json:"gen"`
	Nonce uint64 `json:"nonce"`
}

// redriveHandler is the re-drive for this call: the owner's goes past the
// version cap (CG-A7), the operator's does not. checkOperator has already
// required the owner's active authority.
func redriveHandler() func(uint32, uint64, uint64) (string, error) {
	if owner := sdk.GetEnvKey("contract.owner"); owner != nil && sdk.GetEnv().Caller.String() == *owner {
		return mapping.HandleOwnerRedriveSweep
	}
	return mapping.HandleRedriveSweep
}

//go:wasmexport redriveSweep
func redriveSweep(input *string) *string {
	checkOperator()
	assertNotPaused()
	var p sweepIdParams
	unmarshalParams(input, &p)
	out, err := redriveHandler()(p.Gen, p.Nonce, chainId())
	if err != nil {
		ce.CustomAbort(err)
	}
	return &out
}

//go:wasmexport retireVault
func retireVault(input *string) *string {
	checkOperator()
	assertNotPaused()
	var p struct {
		HoldPurge bool `json:"hold_purge"`
	}
	if input != nil && *input != "" {
		unmarshalParams(input, &p)
	}
	out, err := mapping.ReconcileRetiringVaultsHold(chainId(), p.HoldPurge)
	if err != nil {
		ce.CustomAbort(err)
	}
	return &out
}

//go:wasmexport writeOffDust
func writeOffDust(input *string) *string {
	checkOperator()
	assertNotPaused()
	var p struct {
		Gen *uint32 `json:"gen"` // the owner's: more than dust, of this generation
	}
	if input != nil && *input != "" {
		ownerInput(input, &p)
	}
	if owner := sdk.GetEnvKey("contract.owner"); p.Gen != nil && (owner == nil || sdk.GetEnv().Caller.String() != *owner) {
		ce.CustomAbort(ce.NewContractError(ce.ErrNoPermission, "writeOffDust: only the owner names a generation"))
	}
	out, err := mapping.HandleWriteOffDust(p.Gen)
	if err != nil {
		ce.CustomAbort(err)
	}
	return &out
}

type writeOffTokenParams struct {
	Gen    uint32 `json:"gen"`
	Symbol string `json:"symbol"`
}

//go:wasmexport writeOffToken
func writeOffToken(input *string) *string {
	checkOwner()
	assertNotPaused()
	var p writeOffTokenParams
	ownerInput(input, &p)
	out, err := mapping.HandleWriteOffToken(p.Gen, p.Symbol)
	if err != nil {
		ce.CustomAbort(err)
	}
	return &out
}

// retryTokenSweep is writeOffToken's non-lossy alternative (D-2): migration
// tries the token again. Same params and gates.
//
//go:wasmexport retryTokenSweep
func retryTokenSweep(input *string) *string {
	checkOwner()
	assertNotPaused()
	var p writeOffTokenParams
	ownerInput(input, &p)
	out, err := mapping.HandleRetryTokenSweep(p.Gen, p.Symbol)
	if err != nil {
		ce.CustomAbort(err)
	}
	return &out
}

// -----------------------------------------------------------------------------
// User-facing wasmexports (NOT admin — no propose/execute wrapping)
// -----------------------------------------------------------------------------

// review6 closure (T2-10 / LOW-101): every user-facing wasmexport must
// hard-reject malformed JSON instead of silently treating it as
// zero-valued params. On this base the invariant is provided by the
// canonical unmarshalParams helper (pentest F2 fix, above), which also
// nil-checks the input and tags parse failures with ErrJson — so the
// per-export inline gates from the review6 commit are unnecessary.

//go:wasmexport map
func mapDeposit(input *string) *string {
	var params mapping.MapParams
	unmarshalParams(input, &params)
	if err := mapping.HandleMap(&params, vault(), chainId()); err != nil {
		ce.CustomAbort(ce.WrapContractError(ce.ErrInput, err))
	}
	return nil
}

//go:wasmexport unmapETH
func unmapETH(input *string) *string {
	var params mapping.TransferParams
	unmarshalParams(input, &params)
	status, err := mapping.HandleUnmapETH(&params, vault(), chainId())
	if err != nil {
		ce.CustomAbort(err)
	}
	return &status // RP-11: "issued:{nonce}" or "queued:{seq}"
}

// sendHome: the bridge's bot or the address itself returns its refundable funds of
// one asset to that address: a deposit that fell back to its sender's own account
// (no usable instruction, an ERC-20 transfer, a swap that did not run) or a
// contract's withdrawal for it that came back. Input: "address=0x...&asset=eth".
// Pause-gated through the withdrawal it makes.
//
//go:wasmexport sendHome
func sendHome(input *string) *string {
	if input == nil || *input == "" {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "sendHome requires address=0x...&asset=<eth|symbol>"))
	}
	status, err := mapping.HandleSendHome(*input, vault(), chainId())
	if err != nil {
		ce.CustomAbort(err)
	}
	return &status
}

// reportUnauthorizedSpend (P1): anyone proves a vault generation's address
// sent a transaction the bridge never authorized; sets the theft halt. Not
// pause-gated.
//
//go:wasmexport reportUnauthorizedSpend
func reportUnauthorizedSpend(input *string) *string {
	var params mapping.ReportUnauthorizedSpendParams
	unmarshalParams(input, &params)
	out, err := mapping.HandleReportUnauthorizedSpend(&params)
	if err != nil {
		ce.CustomAbort(err)
	}
	return &out
}

// proveCustody (C2): anyone proves one fund-holding generation's ETH at a
// stored header; once every generation is proven at that header, a shortfall
// against the booked custody sets the solvency halt "si" (a full custody lifts
// it). Not pause-gated.
//
//go:wasmexport proveCustody
func proveCustody(input *string) *string {
	var params mapping.ProveCustodyParams
	unmarshalParams(input, &params)
	out, err := mapping.HandleProveCustody(&params)
	if err != nil {
		ce.CustomAbort(err)
	}
	return &out
}

// updateTokenRate moves a token's price (units per 1 ETH) to what the pool
// named by setTokenRateFeed holds at a stored header (TOKEN-RATE-1), in two
// calls: {"symbol":"usdc","account":{"block_height":H,"account_proof":"<base64
// nodes>"}}, then {"symbol":"usdc","block_height":H,"storage_proof":"<base64
// nodes>"} (or both proofs in one call when they fit). Permissionless: the
// proofs decide.
//
//go:wasmexport updateTokenRate
func updateTokenRate(input *string) *string {
	var params mapping.UpdateTokenRateParams
	unmarshalParams(input, &params)
	out, err := mapping.HandleUpdateTokenRate(&params)
	if err != nil {
		ce.CustomAbort(err)
	}
	return &out
}

// proveTokenRoot / proveTokenCustody (C2 for tokens): anyone proves a
// registered token's storage root at a stored header, then each fund-holding
// generation's balance against it; the complete set compared with the token's
// booked custody sets or clears that token's short flag and "si". Not
// pause-gated.
//
//go:wasmexport proveTokenRoot
func proveTokenRoot(input *string) *string {
	var params mapping.ProveTokenRootParams
	unmarshalParams(input, &params)
	out, err := mapping.HandleProveTokenRoot(&params)
	if err != nil {
		ce.CustomAbort(err)
	}
	return &out
}

//go:wasmexport proveTokenCustody
func proveTokenCustody(input *string) *string {
	var params mapping.ProveTokenCustodyParams
	unmarshalParams(input, &params)
	out, err := mapping.HandleProveTokenCustody(&params)
	if err != nil {
		ce.CustomAbort(err)
	}
	return &out
}

//go:wasmexport unmapERC20
func unmapERC20(input *string) *string {
	var params mapping.TransferParams
	unmarshalParams(input, &params)
	status, err := mapping.HandleUnmapERC20(&params, vault(), chainId())
	if err != nil {
		ce.CustomAbort(err)
	}
	return &status // RP-11: "issued:{nonce}" or "queued:{seq}"
}

// RP-11: move queued withdrawals into flight now. Permissionless: the bot calls
// it whenever the queue is non-empty and a slot is free (after a confirm, after
// a proof brings a fresh pricing header); anyone may. Only this call issues
// queued withdrawals. Never fails: when nothing can be issued it is a no-op.
//
//go:wasmexport drainWithdrawalQueue
func drainWithdrawalQueue(input *string) *string {
	// max: how many to issue in this call (default 1, at most
	// MaxInFlightWithdrawals). Each issue costs ~10-12k RC; set rc_limit to match.
	var p struct {
		Max int `json:"max"`
	}
	if input != nil && *input != "" {
		unmarshalParams(input, &p)
	}
	if p.Max <= 0 {
		p.Max = 1
	}
	if p.Max > int(constants.MaxInFlightWithdrawals) {
		p.Max = int(constants.MaxInFlightWithdrawals)
	}
	out := strconv.Itoa(mapping.DrainWithdrawalQueue(chainId(), p.Max))
	return &out // how many were issued
}

// retryPayoutReturn (PAYOUT-1): the bridge's bot (a registered relayer) swaps
// a held return back to its sender, at its min_out (today's price less 1%) and
// for the first day never below the swap's own floor.
//
//go:wasmexport retryPayoutReturn
func retryPayoutReturn(input *string) *string {
	var p mapping.PayoutReturnParams
	unmarshalParams(input, &p)
	out, err := mapping.HandleRetryPayoutReturn(p.Id, p.MinOut)
	if err != nil {
		ce.CustomAbort(err)
	}
	return &out // the swap's amount_out
}

// releasePayoutReturn (PAYOUT-1): a held return's sender takes it back now, at
// the least they accept (min_out).
//
//go:wasmexport releasePayoutReturn
func releasePayoutReturn(input *string) *string {
	var p mapping.PayoutReturnParams
	unmarshalParams(input, &p)
	if err := mapping.HandleReleasePayoutReturn(p.Id, p.MinOut, p.To, vault(), chainId()); err != nil {
		ce.CustomAbort(err)
	}
	return nil
}

// RP-11: the owner of a queued (not yet issued) withdrawal takes it back.
//
//go:wasmexport cancelQueuedWithdrawal
func cancelQueuedWithdrawal(input *string) *string {
	var p mapping.CancelQueuedParams
	unmarshalParams(input, &p)
	if err := mapping.HandleCancelQueuedWithdrawal(p.Seq); err != nil {
		ce.CustomAbort(err)
	}
	return nil
}

//go:wasmexport confirmSpend
func confirmSpend(input *string) *string {
	var req mapping.ConfirmSpendRequest
	unmarshalParams(input, &req)
	// W4 Cluster F: HandleConfirmSpend signature has NO vaultAddress
	// parameter — it reads ps.VaultAtQueue from the stored PendingSpend.
	if err := mapping.HandleConfirmSpend(&req, chainId()); err != nil {
		ce.CustomAbort(ce.WrapContractError(ce.ErrInput, err))
	}
	return nil
}

// refundWithdrawalGas settles a mined withdrawal's real L1 gas cost that
// confirmSpend recorded (EVM-FEE-1): {"nonce":N,"receipt_proof":"<base64>"},
// the proof of the receipt before it in the same block. Permissionless.
//
//go:wasmexport refundWithdrawalGas
func refundWithdrawalGas(input *string) *string {
	var p mapping.RefundWithdrawalGasParams
	unmarshalParams(input, &p)
	if err := mapping.HandleRefundWithdrawalGas(&p); err != nil {
		ce.CustomAbort(ce.WrapContractError(ce.ErrInput, err))
	}
	return nil
}

// settleWithdrawalReceipt settles an ETH withdrawal confirmSpend closed on its
// inclusion proof (CONFIRM-RECEIPT-CAP-1) from its own receipt:
// {"block_height":H,"tx_index":I,"receipt_proof":"<base64>"}, where it mined.
// A reverted receipt refunds the value; either status settles the gas.
// Permissionless.
//
//go:wasmexport settleWithdrawalReceipt
func settleWithdrawalReceipt(input *string) *string {
	var p mapping.SettleWithdrawalReceiptParams
	unmarshalParams(input, &p)
	if err := mapping.HandleSettleWithdrawalReceipt(&p); err != nil {
		ce.CustomAbort(ce.WrapContractError(ce.ErrInput, err))
	}
	return nil
}

//go:wasmexport transfer
func transfer(input *string) *string {
	var params mapping.TransferParams
	unmarshalParams(input, &params)
	if err := mapping.HandleTransfer(&params); err != nil {
		ce.CustomAbort(err)
	}
	return nil
}

//go:wasmexport transferFrom
func transferFrom(input *string) *string {
	var params mapping.TransferParams
	unmarshalParams(input, &params)
	if err := mapping.HandleTransferFrom(&params); err != nil {
		ce.CustomAbort(err)
	}
	return nil
}

//go:wasmexport approve
func approve(input *string) *string {
	var params mapping.AllowanceParams
	unmarshalParams(input, &params)
	if err := mapping.HandleApprove(&params); err != nil {
		ce.CustomAbort(err)
	}
	return nil
}

//go:wasmexport unmapFrom
func unmapFrom(input *string) *string {
	var params mapping.TransferParams
	unmarshalParams(input, &params)
	status, err := mapping.HandleUnmapFromStatus(&params, vault(), chainId())
	if err != nil {
		ce.CustomAbort(err)
	}
	return &status // RP-11: "issued:{nonce}" or "queued:{seq}"
}

//go:wasmexport increaseAllowance
func increaseAllowance(input *string) *string {
	var params mapping.AllowanceParams
	unmarshalParams(input, &params)
	if err := mapping.HandleIncreaseAllowance(&params); err != nil {
		ce.CustomAbort(err)
	}
	return nil
}

//go:wasmexport decreaseAllowance
func decreaseAllowance(input *string) *string {
	var params mapping.AllowanceParams
	unmarshalParams(input, &params)
	if err := mapping.HandleDecreaseAllowance(&params); err != nil {
		ce.CustomAbort(err)
	}
	return nil
}

// depositAddress returns the active vault's MagiDeposit address (RP-7,
// EIP-55), where a deposit for an explicit Magi recipient is made; "" while
// there is no vault or its MagiDeposit's code has not been attested (I-28:
// ETH sent to the address before the contract exists is lost for good).
//
//go:wasmexport depositAddress
func depositAddress(_ *string) *string {
	out := ""
	if dc, ok := mapping.ActiveDepositAddress(); ok {
		out = crypto.ChecksumHex(dc)
	}
	return &out
}

// depositAddressV2 is depositAddress for MagiDepositV2, whose recipient takes
// 256 bytes (AFFILIATE-HBD-1): "" until its code is attested. depositAddress
// keeps naming MagiDeposit, so a page that knows only v1 keeps working.
//
//go:wasmexport depositAddressV2
func depositAddressV2(_ *string) *string {
	out := ""
	if dc, ok := mapping.ActiveDepositAddressV2(); ok {
		out = crypto.ChecksumHex(dc)
	}
	return &out
}

// attestDepositContract records that a generation's MagiDeposit has code on
// L1 (I-28), from an account proof of its CREATE2 address at a stored header:
// {"gen":N,"block_height":H,"account_proof":"<base64 nodes>"}, plus
// "version":2 for MagiDepositV2. Permissionless (it records only what the
// proof shows); a second call is a no-op.
//
//go:wasmexport attestDepositContract
func attestDepositContract(input *string) *string {
	var p mapping.AttestDepositContractParams
	unmarshalParams(input, &p)
	out, err := mapping.HandleAttestDepositContract(&p)
	if err != nil {
		ce.CustomAbort(err)
	}
	return &out
}

//go:wasmexport getInfo
//
// Pentest finding F3: previously returned nil, which broke
// `register_token` on the DEX router (and any other contract that
// queries the bridge for asset metadata). The router expects a
// JSON {"name":"Ether","symbol":"ETH","decimals":"18"} for the
// primary mapping; matches the BTC mapping contract's getInfo
// shape and the dex-contracts/types.MappingContractInfoReturn.
//
// SP-0b: the router registers every mapped asset by name and checks the
// symbol getInfo returns, so with only ETH here no token (USDC) could ever be
// registered or routed. A payload {"symbol":"usdc"} now answers for that
// registered token, {"symbol":"eth"} for ETH, each with what a contract
// withdrawing it needs: its proof fee (charged on top of a withdrawal, in the
// asset's base units) and a token's L1 address (unmapERC20 takes it). No
// payload, an unknown symbol or unparsable input answer the bare ETH record as
// before (the router then refuses a name that differs).
func getInfo(input *string) *string {
	if input != nil && *input != "" {
		var q struct {
			Symbol string `json:"symbol"`
			// Fees: also answer payout_gas_fee (PAYOUT-1), what a payout of
			// this asset pays for gas now in its base units, for a wallet to
			// show what arrives. It reads the newest L1 header, so the router's
			// own getInfo leaves it out.
			Fees bool `json:"fees"`
			// GasLimit (ETH): price the payout at the gas_limit the wallet will
			// send with it (its recipient's estimate); 0 = the default.
			GasLimit uint64 `json:"gas_limit"`
		}
		if json.Unmarshal([]byte(*input), &q) == nil && q.Symbol != "" {
			var rec map[string]string
			if q.Symbol == constants.NativeAsset {
				rec = map[string]string{"name": "Ether", "symbol": "ETH", "decimals": "18"}
			} else if t, addr := mapping.TokenBySymbol(q.Symbol); t != nil {
				rec = map[string]string{
					"name": t.Symbol, "symbol": t.Symbol, "decimals": strconv.FormatUint(uint64(t.Decimals), 10),
					"token_address": addr,
				}
			}
			if rec != nil {
				rec["proof_fee"] = mapping.ProofFee(q.Symbol).String()
				if q.Fees {
					// Without a fresh L1 header a payout waits for one and is
					// priced then: the fee is told from the newest header there
					// is, marked "stale", so a wallet can still say about what
					// it costs. "" when it cannot be priced at all. payout_gas_wei
					// is the same fee in wei, what max_fee is given in.
					rec["payout_gas_fee"] = ""
					if f, wei, stale := mapping.PayoutGasFee(q.Symbol, q.GasLimit); f != nil {
						rec["payout_gas_fee"] = f.String()
						rec["payout_gas_wei"] = wei.String()
						if stale {
							rec["stale"] = "1"
						}
					}
				}
				if b, err := json.Marshal(rec); err == nil {
					out := string(b)
					return &out
				}
			}
		}
	}
	info := `{"name":"Ether","symbol":"ETH","decimals":"18"}`
	return &info
}

// -----------------------------------------------------------------------------
// review6 H2: the `addBlocks` wasmexport (and the underlying
// blocklist.HandleAddBlocks) was REMOVED. Headers are sourced exclusively
// from the configured ZK header-verifier contract via the readState
// indirection in blocklist/blocks.go. See REVIEW6-VALIDATION.md for the
// architectural rationale (oracle-trusted writes were the unbacked-mint
// surface that composed with H10/H9/X3/L1).
//
// To bootstrap a fresh deployment, deploy the ZK header verifier first
// and pass its contract id into `execute` via a `setVerifierContract`
// payload (this path is already gated by the propose/execute timelock).
// -----------------------------------------------------------------------------

// -----------------------------------------------------------------------------
// W4 Cluster C — propose / execute / cancel / expireProposal wasmexports.
// -----------------------------------------------------------------------------

// ownerInput reads what the owner's signers were shown: each field named once.
func ownerInput(input *string, req interface{}) {
	if input != nil {
		if err := admin.NamedOnce(*input); err != nil {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, err.Error()))
		}
	}
	unmarshalParams(input, req)
}

//go:wasmexport propose
func propose(input *string) *string {
	checkOwner()
	var req admin.ProposeRequest
	ownerInput(input, &req)
	payload, err := admin.DecodePayloadHex(req.PayloadHex)
	if err != nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrInvalidHex, "payload_hex invalid"))
	}
	env := sdk.GetEnv()
	id, perr := admin.Propose(req.Action, payload, env.Caller.String(), env.BlockHeight)
	if perr != nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, perr.Error()))
	}
	resp := admin.ProposeResponse{ProposalId: id, ExecHeight: 0}
	if pp := admin.LoadProposal(id); pp != nil {
		resp.ExecHeight = pp.ExecHeight
	}
	out, _ := json.Marshal(resp)
	s := string(out)
	return &s
}

//go:wasmexport execute
func execute(input *string) *string {
	checkOwner()
	var req admin.IdRequest
	ownerInput(input, &req)
	env := sdk.GetEnv()
	pp, err := admin.ExecuteValidated(req.ProposalId, env.BlockHeight, env.Caller.String())
	if err != nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, err.Error()))
	}
	dispatchAdmin(pp.Action, pp.Payload)
	return nil
}

//go:wasmexport cancel
func cancel(input *string) *string {
	checkOwner()
	var req admin.IdRequest
	ownerInput(input, &req)
	env := sdk.GetEnv()
	if err := admin.Cancel(req.ProposalId, env.Caller.String()); err != nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, err.Error()))
	}
	return nil
}

//go:wasmexport expireProposal
func expireProposal(input *string) *string {
	var req admin.IdRequest
	if input != nil {
		json.Unmarshal([]byte(*input), &req)
	}
	env := sdk.GetEnv()
	if err := admin.ExpireProposal(req.ProposalId, env.BlockHeight, env.Caller.String()); err != nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, err.Error()))
	}
	return nil
}

// -----------------------------------------------------------------------------
// W4 Cluster E withdrawal-lifecycle wasmexports.
// expireWithdrawal: CRIT #26 D-E-3 permissionless after WithdrawalExpiryWindow.
// cancelMyWithdrawal: CRIT #26 companion (only ps.From + mandatory proof).
// confirmSpendSchema: CRIT #5 D-E-1 schema introspection for the bot.
// -----------------------------------------------------------------------------

//go:wasmexport expireWithdrawal
func expireWithdrawal(input *string) *string {
	if input == nil || *input == "" {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "expireWithdrawal: empty payload"))
	}
	var params mapping.ExpireWithdrawalParams
	if err := json.Unmarshal([]byte(*input), &params); err != nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "expireWithdrawal: bad payload"))
	}
	if err := mapping.HandleExpireWithdrawal(params.Nonce, params.Proof, chainId()); err != nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, err.Error()))
	}
	return nil
}

//go:wasmexport cancelMyWithdrawal
func cancelMyWithdrawal(input *string) *string {
	if input == nil || *input == "" {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "cancelMyWithdrawal: empty payload"))
	}
	var params mapping.CancelMyWithdrawalParams
	if err := json.Unmarshal([]byte(*input), &params); err != nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "cancelMyWithdrawal: bad payload"))
	}
	if err := mapping.HandleCancelMyWithdrawal(params.Nonce, params.Proof, chainId()); err != nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, err.Error()))
	}
	return nil
}

// rollWithdrawal: D3 escape for a withdrawal that never mines (see
// mapping.HandleRollWithdrawal). Anyone, after WithdrawalRollWindow L1 blocks.
//
// E23: the vault goes live once the primary key has shown it can sign
// (mapping/vaultcheck.go).
//
//go:wasmexport requestVaultCheck
func requestVaultCheck(_ *string) *string {
	if err := mapping.HandleRequestVaultCheck(chainId()); err != nil {
		ce.CustomAbort(err)
	}
	return nil
}

type attestVaultParams struct {
	Signature string `json:"signature"`
}

//go:wasmexport attestVault
func attestVault(input *string) *string {
	var params attestVaultParams
	unmarshalParams(input, &params)
	if err := mapping.HandleAttestVault(params.Signature, chainId()); err != nil {
		ce.CustomAbort(err)
	}
	return nil
}

//go:wasmexport rollWithdrawal
func rollWithdrawal(input *string) *string {
	var params mapping.RollWithdrawalParams
	unmarshalParams(input, &params)
	if err := mapping.HandleRollWithdrawal(params.Nonce, vault(), chainId()); err != nil {
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, err.Error()))
	}
	return nil
}

//go:wasmexport confirmSpendSchema
func confirmSpendSchema(_ *string) *string {
	s := mapping.ConfirmSpendSchemaJSON
	return &s
}

// -----------------------------------------------------------------------------
// dispatchAdmin — invoked from execute() AFTER the timelock has elapsed.
// W4 Cluster E lifecycle handlers (expireWithdrawal/cancelMyWithdrawal/
// confirmSpendSchema + clearTestnetState) land in a subsequent commit.
// -----------------------------------------------------------------------------

func dispatchAdmin(action string, payload []byte) {
	switch action {

	// Fund-affecting (Long, 400K blocks)
	// setVault was removed (A18): the vault is the TSS primary key's address.

	case "setVerifierContract":
		// Allowed while paused.
		var p struct {
			ContractId string `json:"contract_id"`
		}
		if err := json.Unmarshal(payload, &p); err != nil {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "setVerifierContract: bad payload"))
		}
		// Pentest finding EVM-C8 / MED-23 (M18-D22): an empty verifier id makes
		// blocklist.readState short-circuit to nil for EVERY header read —
		// silently nuking the ZK trust root and wedging all bridge ops with
		// "no block headers available". Reject so the verifier can only ever
		// land on a real, non-empty id.
		if p.ContractId == "" {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "verifier contract_id must be non-empty"))
		}
		// Allowed while withdrawals are open (MED-134 refused it): the
		// verifier can be replaced at any time, also one that stopped.
		// Withdrawals stay confirmable: the new verifier follows
		// the same Ethereum chain and stores any older block on demand
		// (attestHeaders, submitHeaders).
		sdk.StateSetObject(constants.VerifierContractIdKey, p.ContractId)

	case "setVaultBackup":
		var p struct {
			Wallet string `json:"wallet"`
		}
		if err := json.Unmarshal(payload, &p); err != nil {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "setVaultBackup: bad payload"))
		}
		if err := mapping.SetVaultBackup(p.Wallet); err != nil {
			ce.CustomAbort(err)
		}

	case "createKey":
		// Kept for the timelocked path; the direct createKey export is the same
		// mint, behind the same NN#3 gate.
		if funded, err := mapping.AnyFundedSupersededGen(); err != nil || funded {
			ce.CustomAbort(ce.NewContractError(ce.ErrTransaction,
				"cannot create a new key while a superseded generation still holds funds (NN#3)"))
		}
		createPrimaryKey()

	case "renewKey":
		// CRIT #17 flag 1 / W4 Cluster F D-F-1: TssRenewKey extends
		// ExpiryEpoch (NOT TssCreateKey, which would be a no-op).
		// D7: allowed while paused: a pause that outlasts the key's expiry
		// window must not retire the key that holds every deposit. A01: every
		// fund-holding generation's key.
		renewVaultKeys()

	// Operator-tactical (28.8K blocks, 24h)
	// registerPublicKey was removed (A18): it stored a public key nothing read;
	// the key comes from the TSS group (TssGetKey).

	case "replaceWithdrawal":
		assertNotPaused()
		if err := mapping.HandleReplaceWithdrawal(vault(), chainId()); err != nil {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, err.Error()))
		}

	case "clearNonce":
		assertNotPaused()
		var p mapping.ClearNonceParams
		if err := json.Unmarshal(payload, &p); err != nil {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "clearNonce: bad payload"))
		}
		if err := mapping.HandleClearNonce(chainId(), p.Proof); err != nil {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, err.Error()))
		}

	// Operational (7.2K blocks, 6h)
	case "registerToken":
		assertNotPaused()
		var p mapping.RegisterTokenParams
		if err := json.Unmarshal(payload, &p); err != nil {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "registerToken: bad payload"))
		}
		addr, herr := crypto.HexToAddress(p.Address)
		if herr != nil {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "registerToken: invalid address"))
		}
		// MED-21 (M18-D20): the registry record is pipe-delimited
		// (`symbol|decimals|minWithdrawal`). A symbol containing '|' splits the
		// stored record and corrupts the positional parse in getTokenInfo. Also
		// reject empty / over-long symbols so the stored record stays bounded
		// and well-formed.
		if p.Symbol == "" || len(p.Symbol) > constants.MaxTokenSymbolLen {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "registerToken: symbol empty or too long"))
		}
		if strings.Contains(p.Symbol, "|") {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "registerToken: symbol must not contain '|'"))
		}
		// E1 (RV re-verify): the balance key is `a-{addr}-{asset}` and the
		// allowed-symbol marker is `as-{symbol}`. A symbol containing the '-'
		// path delimiter (or ':' account-domain separator) could alias another
		// account's key or another symbol's marker, re-opening the key-injection
		// E1 closes. Real token symbols never need these characters.
		if strings.ContainsAny(p.Symbol, "-:") {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "registerToken: symbol must not contain '-' or ':'"))
		}
		if p.Symbol == constants.NativeAsset {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "registerToken: symbol must not shadow the native 'eth' asset"))
		}
		// MED-20 (M18-D9): bound MinWithdrawal. A negative value is nonsensical;
		// MaxInt64 (or anything above MaxTokenMinWithdrawal) makes every unmap
		// of this token revert at the min-withdrawal gate — an admin-induced
		// per-token DoS.
		if p.MinWithdrawal < 0 || p.MinWithdrawal > constants.MaxTokenMinWithdrawal {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "registerToken: min_withdrawal out of range"))
		}
		// USDC-1 B: the revert fee is kept out of a reverted withdrawal's refund,
		// so it must not exceed the smallest withdrawal (the refund stays >= 0).
		effMin := p.MinWithdrawal
		if effMin <= 0 {
			effMin = constants.MinUSDCWithdrawal
		}
		if p.RevertFee < 0 || p.RevertFee > effMin {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "registerToken: revert_fee must be between 0 and min_withdrawal"))
		}
		// USDC-GAS-1: 0 = ERC20TransferGas, else within the token gas bounds.
		if p.GasLimit != 0 && (p.GasLimit < constants.MinTokenGasLimit || p.GasLimit > constants.MaxTokenGasLimit) {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "registerToken: gas_limit out of range"))
		}
		// The token's proving fee stays at most half its minimum deposit, as
		// setProofFee requires, so a deposit at the floor still credits most of
		// it (DEPOSIT-PROOFFEE-1: deposits and withdrawals both pay the fee).
		newFloor := big.NewInt((&mapping.TokenInfo{MinWithdrawal: effMin}).MinDeposit())
		if mapping.ProofFee(p.Symbol).Cmp(mapping.MaxProofFee(newFloor)) > 0 {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "registerToken: min_withdrawal would put the proving fee above half the minimum deposit; lower the fee first"))
		}
		if err := mapping.RegisterTokenFull(chainId(), addr, p.Symbol, p.Decimals, p.MinWithdrawal, p.RevertFee, p.GasLimit); err != nil {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "registerToken: "+err.Error()))
		}

	case "setETHGasLimit":
		// GLAM-1: the default L1 gas limit of an ETH withdrawal (an unmap may
		// set its own). Raise it when the chain prices account creation higher
		// (Glamsterdam, EIP-8037); a pending withdrawal keeps the limit it was
		// signed with.
		var p struct {
			GasLimit uint64 `json:"gas_limit"`
		}
		if err := json.Unmarshal(payload, &p); err != nil {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "setETHGasLimit: bad payload"))
		}
		if p.GasLimit < constants.ETHTransferGas || p.GasLimit > constants.MaxETHGasLimit {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "setETHGasLimit: gas_limit out of range"))
		}
		mapping.SetETHGasLimit(p.GasLimit)

	case "setProofFee":
		// The proving fee of one asset ("eth" or a registered token's symbol),
		// in its smallest unit; 0 removes it. At most half the asset's smallest
		// creditable deposit, so a compromised owner key cannot take deposits
		// through it.
		var p struct {
			Asset  string `json:"asset"`
			Amount string `json:"amount"`
		}
		if err := json.Unmarshal(payload, &p); err != nil {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "setProofFee: bad payload"))
		}
		fee, ok := new(big.Int).SetString(p.Amount, 10)
		if !ok || fee.Sign() < 0 {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "setProofFee: amount must be a non-negative integer"))
		}
		floor := mapping.ProofFeeFloor(p.Asset)
		if floor == nil {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "setProofFee: unknown asset "+p.Asset))
		}
		if fee.Cmp(mapping.MaxProofFee(floor)) > 0 {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "setProofFee: amount above half the asset's minimum deposit"))
		}
		if mapping.HasTokenRateFeed(p.Asset) {
			ce.CustomAbort(ce.NewContractError(ce.ErrIntent, "setProofFee: "+p.Asset+" follows the eth proving fee at its proven rate (setTokenRateFeed): set eth's, or remove the feed"))
		}
		mapping.SetProofFee(p.Asset, fee)

	case "setTokenGasRate":
		// A11: the price of 1 ETH in a registered token's smallest units, so
		// an ERC-20 withdrawal pays its L1 gas in the token; it is never removed. The
		// fee it sets is at most half the token's minimum withdrawal.
		var p struct {
			Symbol string `json:"symbol"`
			Rate   string `json:"rate"`
		}
		if err := json.Unmarshal(payload, &p); err != nil {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "setTokenGasRate: bad payload"))
		}
		rate, ok := new(big.Int).SetString(p.Rate, 10)
		if !ok || rate.Sign() < 0 {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "setTokenGasRate: rate must be a non-negative integer"))
		}
		if p.Symbol == "" || p.Symbol == "eth" || mapping.ProofFeeFloor(p.Symbol) == nil {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "setTokenGasRate: not a registered token: "+p.Symbol))
		}
		if mapping.HasTokenRateFeed(p.Symbol) {
			ce.CustomAbort(ce.NewContractError(ce.ErrIntent, "setTokenGasRate: "+p.Symbol+"'s rate is proven from its price feed (setTokenRateFeed): remove the feed to set it by hand"))
		}
		if rate.Sign() == 0 {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "setTokenGasRate: without a rate the gas reserve would pay every "+p.Symbol+" withdrawal's gas"))
		}
		mapping.SetTokenGasRate(p.Symbol, rate)

	case "registerRouter":
		assertNotPaused()
		// MED-23 (M18-D22): reject an empty router id. routeDeposit treats an
		// empty/absent router id as "no router" and silently skips swap routing
		// (handlers.go:727); writing "" here would silently disable all swaps
		// rather than fail loud.
		if len(payload) == 0 {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "registerRouter: empty router id"))
		}
		// PS-4 (decided 11-05, BTC VR2-20 parity, btc-mapping main.go
		// RegisterRouter): set-once on every network. The router is granted an
		// allowance over each swap-routed deposit's credit (handlers.go
		// routeDeposit), so re-pointing it hands a live spend authority over
		// real deposits to another contract. A change needs a contract update.
		// The same id again is a no-op; another id fails loudly, so a timelocked
		// proposal cannot look executed while it changed nothing.
		if cur := sdk.StateGetObject(constants.RouterContractIdKey); cur != nil && *cur != "" {
			if *cur != string(payload) {
				ce.CustomAbort(ce.NewContractError(ce.ErrIntent, "registerRouter: the router is set once ("+*cur+"); a change needs a contract update"))
			}
			break
		}
		sdk.StateSetObject(constants.RouterContractIdKey, string(payload))

	// setGasReserve REMOVED: the gas reserve is now funded exclusively by the
	// proof-backed `to_reserve` native-ETH deposit instruction, which grows
	// Active("eth") in lockstep with the reserve (DEPOSIT-FREE-1: there is no
	// deposit tax any more; a deposit pays only the proving fee, DEPOSIT-PROOFFEE-1). A bare admin write could bump the counter without moving Active,
	// breaking the Active == User + Fee + reserve invariant — the source of the
	// TrackReserveSpend divergence. See mapping.HandleMap's to_reserve branch.

	// review6 H2: `seedBlocks` and `setOracleAccount` cases removed. Header
	// state is owned by the ZK verifier contract; account-mapping no longer
	// accepts header writes from any caller (operator or oracle account).

	case "registerRelayer":
		assertNotPaused()
		var p struct {
			Account string `json:"account"`
		}
		if err := json.Unmarshal(payload, &p); err != nil {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "registerRelayer: bad payload"))
		}
		if p.Account == "" {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "registerRelayer: empty account"))
		}
		// A5: a relayer must be a Magi identity that can sign the map call.
		if sdk.VerifyAddress(p.Account) == string(sdk.AddressDomainUnknown) {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "registerRelayer: invalid account \""+p.Account+"\""))
		}
		mapping.SetRelayer(p.Account)

	case "deregisterRelayer":
		assertNotPaused()
		var p struct {
			Account string `json:"account"`
		}
		if err := json.Unmarshal(payload, &p); err != nil {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "deregisterRelayer: bad payload"))
		}
		if p.Account == "" {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "deregisterRelayer: empty account"))
		}
		mapping.UnsetRelayer(p.Account)

	case "clearTestnetState":
		// W4 Cluster E D-E-8 chain-gated handler.
		assertNotPaused()
		if err := mapping.HandleClearTestnetState(); err != nil {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, err.Error()))
		}

	case "setMaxWithdrawPerBlock":
		// P2 (BTC-C3 parity): the per-Hive-block withdrawal cap of one asset
		// ("eth" or a registered token symbol); "0" turns it off.
		var p struct {
			Asset  string `json:"asset"`
			Amount string `json:"amount"`
		}
		if err := json.Unmarshal(payload, &p); err != nil || p.Asset == "" {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "setMaxWithdrawPerBlock: payload {asset, amount}"))
		}
		v, ok := new(big.Int).SetString(strings.TrimSpace(p.Amount), 10)
		if !ok || v.Sign() < 0 || v.BitLen() > mapping.MaxWithdrawPerBlockBits {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "setMaxWithdrawPerBlock: amount must be an integer from 0 to 2^256-1"))
		}
		if p.Asset != constants.NativeAsset && sdk.StateGetObject(constants.AllowedSymbolPrefix+p.Asset) == nil {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "setMaxWithdrawPerBlock: unknown asset "+p.Asset))
		}
		mapping.SetMaxWithdrawPerBlock(p.Asset, v)

	case "setTokenRateFeed":
		// TOKEN-RATE-1: the Uniswap v3 pool a token's price in ETH is proven
		// from {symbol, pool, slot, eth_is_token0}; an empty pool removes it.
		var p mapping.SetTokenRateFeedParams
		if err := json.Unmarshal(payload, &p); err != nil {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "setTokenRateFeed: payload {symbol, pool, slot, eth_is_token0}"))
		}
		if err := mapping.SetTokenRateFeed(&p); err != nil {
			ce.CustomAbort(err)
		}

	case "setTokenCustody":
		// C2 for tokens: where a registered token keeps a holder's balance
		// {asset, slot, bits, gap} (USDC v2.2: slot 9, bits 255).
		var p mapping.SetTokenCustodyParams
		if err := json.Unmarshal(payload, &p); err != nil {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "setTokenCustody: payload {asset, slot, bits, gap}"))
		}
		if err := mapping.SetTokenCustody(&p); err != nil {
			ce.CustomAbort(err)
		}

	// Emergency (Immediate, 0 blocks)
	case "clearTheftHalt":
		// P1: resuming this bridge's keysigns after a reported theft is the
		// owner's deliberate call (the BTC contract's clearTheftHalt).
		mapping.ClearTheftHalt()

	case "setCustodyCheck":
		// C2: the custody check's switch (THORChain StopSolvencyCheck), {"on":bool}.
		// Off lifts a custody halt at once, so it is immediate like unpause.
		var p struct {
			On *bool `json:"on"`
		}
		if err := json.Unmarshal(payload, &p); err != nil || p.On == nil {
			ce.CustomAbort(ce.NewContractError(ce.ErrInput, "setCustodyCheck: payload {on: bool}"))
		}
		mapping.SetCustodyCheck(*p.On)

	case "pause":
		sdk.StateSetObject(constants.PausedKey, "1")

	case "unpause":
		sdk.StateDeleteObject(constants.PausedKey)

	default:
		ce.CustomAbort(ce.NewContractError(ce.ErrInput, "dispatchAdmin: unknown action "+action))
	}
}
