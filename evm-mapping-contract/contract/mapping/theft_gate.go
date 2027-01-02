package mapping

import (
	"strconv"
	"strings"

	"evm-mapping-contract/contract/constants"
	ce "evm-mapping-contract/contract/contracterrors"
	"evm-mapping-contract/contract/crypto"
	"evm-mapping-contract/sdk"
)

// P1 THEFT-HALT-EVM (BTC parity: btc-mapping-contract theft_gate.go,
// reportUnauthorizedSpend + clearTheftHalt). The BTC contract lets anyone prove
// with SPV that a registered vault coin was spent by a transaction it did not
// authorize; it then sets "th" and every node stops issuing BTC vault keysigns.
//
// An EVM vault is an account: every transaction it sends uses its next nonce,
// so the contract's own counters say how many transactions it ever authorized
// from each generation's address (authorizedNonceCount): the withdrawal nonces
// while the generation was active (they restart at 0 for each new active
// address), and the sweep nonces after its cut-over (they start at its
// withdrawal ceiling). Re-drives, replacements and roll-backs re-sign an
// already authorized nonce; the vault check signs a message, not a
// transaction. So a vault address whose nonce, proven by an account proof
// against a ZK-verified header, is ABOVE its authorized count has sent a
// transaction the contract never asked for: a stolen or rogue key. That is the
// report. It moves no funds and sets only the flag the node reads ("th", the
// same key as the BTC contract's); it is permissionless and not pause-gated
// (a theft during a pause must still halt). Clearing it is the owner's
// deliberate call (clearTheftHalt, immediate like unpause).
//
// A proof at an older header shows a lower nonce, so it can only fail to
// report, never report falsely; the counters only grow.

// authorizedNonceCount is how many L1 transactions the contract has authorized
// from generation v's address.
func authorizedNonceCount(v *Vault) uint64 {
	switch {
	case v.Status == VaultStatusActive:
		if _, held := WithdrawNonceHolder(); held {
			return firstNonce(v.Generation) // a superseded generation still holds the withdrawal nonces
		}
		return GetPendingNonce()
	case isSupersededStatus(v.Status) || v.Status == VaultStatusPurged:
		n := SweepNonce(v.Generation)
		if c, ok := WithdrawCeiling(v.Generation); ok && c > n {
			n = c
		}
		return n
	default: // pending: it has authorized nothing
		return 0
	}
}

// ReportUnauthorizedSpendParams: the generation and an account proof of its
// address at a stored header.
type ReportUnauthorizedSpendParams struct {
	Gen   uint32        `json:"gen"`
	Proof *AccountProof `json:"proof"`
}

// HandleReportUnauthorizedSpend sets the theft halt when the proven nonce of
// the generation's address is above what the contract authorized.
func HandleReportUnauthorizedSpend(p *ReportUnauthorizedSpendParams) (string, error) {
	if p == nil || p.Proof == nil {
		return "", ce.NewContractError(ce.ErrInput, "reportUnauthorizedSpend: gen and proof required")
	}
	FoldLegacyKeyIfNeeded(false)
	vaults, _, _, err := LoadVaultState()
	if err != nil {
		return "", err
	}
	var v *Vault
	for i := range vaults {
		if vaults[i].Generation == p.Gen {
			v = &vaults[i]
			break
		}
	}
	if v == nil {
		return "", ce.NewContractError(ce.ErrInput, "reportUnauthorizedSpend: no generation "+strconv.FormatUint(uint64(p.Gen), 10))
	}
	// A generation is purged only when it is empty, no open sweep pays it and its
	// deposit window is over: its key can no longer take anything of the bridge's,
	// so it does not halt the bridge. Nor
	// does an empty, replaced one again that a report names (it takes no deposits).
	if v.Status == VaultStatusPurged || isSupersededStatus(v.Status) && theftProvenNonce(v.Generation) > 0 && !genFunded(v.Generation) {
		return "", ce.NewContractError(ce.ErrIntent, "reportUnauthorizedSpend: generation "+
			strconv.FormatUint(uint64(p.Gen), 10)+" is replaced and holds nothing of the bridge's")
	}
	addr, ok := GenAddress(v)
	if !ok {
		return "", ce.NewContractError(ce.ErrInput, "reportUnauthorizedSpend: the generation has no key address")
	}
	nonce, _, code, err := provenAccountCode(p.Proof, addr)
	if err != nil {
		return "", err
	}
	auth := authorizedNonceCount(v)
	// Code at the address is a delegation (EIP-7702) only its key can sign. The bridge
	// has it sign for the vault's backup alone (vault_backup.go), so any other is
	// reported like an unauthorized transaction. That
	// is evidence once per vault: an old proof, or another code, says nothing new.
	seen := sdk.StateGetObject(constants.TheftCodePrefix + strconv.FormatUint(uint64(p.Gen), 10))
	newCode := code != "" && seen == nil && !authorizedCode(p.Gen, code)
	if nonce <= auth && !newCode {
		return "", ce.NewContractError(ce.ErrIntent, "no unauthorized spend: proven nonce "+
			strconv.FormatUint(nonce, 10)+" <= authorized "+strconv.FormatUint(auth, 10))
	}
	// THEFT-CLEAR-REARM-1: a theft the owner already cleared stays provable for
	// good (L1 nonces never go back). Only a nonce above the acknowledged level
	// is new evidence.
	if acked, ok := theftAckedNonce(p.Gen); ok && nonce <= acked && !newCode {
		return "", ce.NewContractError(ce.ErrIntent, "no new unauthorized spend: proven nonce "+
			strconv.FormatUint(nonce, 10)+" <= the theft the owner acknowledged at "+strconv.FormatUint(acked, 10))
	}
	recordTheftEvidence(p.Gen, nonce)
	if newCode {
		sdk.StateSetObject(constants.TheftCodePrefix+strconv.FormatUint(uint64(p.Gen), 10), code)
	}
	sdk.StateSetObject(constants.TheftHaltKey, "1")
	sdk.Log("security|evm-theft-halt|gen=" + strconv.FormatUint(uint64(p.Gen), 10) + "|addr=" + crypto.AddressToHex(addr) +
		"|nonce=" + strconv.FormatUint(nonce, 10) + "|authorized=" + strconv.FormatUint(auth, 10) +
		"|block=" + strconv.FormatUint(p.Proof.BlockHeight, 10))
	if nonce <= auth {
		return "theft halt set: generation " + strconv.FormatUint(uint64(p.Gen), 10) + " has code the bridge never authorized", nil
	}
	return "theft halt set: generation " + strconv.FormatUint(uint64(p.Gen), 10) + " sent " +
		strconv.FormatUint(nonce-auth, 10) + " transaction(s) the bridge never authorized", nil
}

// TheftHalted reports whether the theft halt is set.
func TheftHalted() bool {
	s := sdk.StateGetObject(constants.TheftHaltKey)
	return s != nil && *s != ""
}

// ClearTheftHalt removes the flag (owner). Cleared by DELETION: the node reads
// any non-empty value as a halt (consensus_version.go refreshBtcTheftHalt rule).
// It also acknowledges every piece of evidence reported since the last clear
// (THEFT-CLEAR-REARM-1), so the next report round cannot set the flag again
// from the same theft; a further theft (a higher nonce, another substitution)
// still halts.
func ClearTheftHalt() {
	reported := ActiveVaultReported()
	for _, g := range stateList(constants.TheftEvidenceListKey) {
		if e, ok := stateUint(constants.TheftEvidencePrefix + g); ok {
			if a, had := stateUint(constants.TheftAckPrefix + g); !had || e > a {
				sdk.StateSetObject(constants.TheftAckPrefix+g, strconv.FormatUint(e, 10))
			}
		}
		sdk.StateDeleteObject(constants.TheftEvidencePrefix + g)
	}
	sdk.StateDeleteObject(constants.TheftEvidenceListKey)
	for _, id := range stateList(constants.TheftSubListKey) {
		sdk.StateSetObject(constants.TheftSubPrefix+id, "a")
	}
	sdk.StateDeleteObject(constants.TheftSubListKey)
	sdk.StateDeleteObject(constants.TheftHaltKey)
	// The vault in use keeps its mark after the clear, and nodes
	// and bot let no sweep into it through until another key is active.
	if _, _, gen, err := LoadVaultState(); reported && err == nil {
		sdk.StateSetObject(constants.TheftEvidencePrefix+strconv.FormatUint(uint64(gen), 10), strconv.FormatUint(max(theftProvenNonce(gen), 1), 10))
	}
}

// theftProvenNonce is the L1 nonce the newest theft report proved for
// generation gen, cleared or not (0: none). All numbers below it are spent.
func theftProvenNonce(gen uint32) uint64 {
	n, _ := stateUint(constants.TheftEvidencePrefix + strconv.FormatUint(uint64(gen), 10))
	acked, _ := theftAckedNonce(gen)
	return max(n, acked)
}

// ActiveVaultReported reports whether a theft report names the vault in use: by its
// nonce, cleared or not, or by a replaced transaction (the ids carry the address).
// It has to be replaced, whatever an old vault still holds.
func ActiveVaultReported() bool {
	vaults, _, activeGen, err := LoadVaultState()
	i := firstVaultWithStatus(vaults, VaultStatusActive)
	if err != nil || i < 0 {
		return false
	}
	addr, _ := GenAddress(&vaults[i])
	return theftProvenNonce(activeGen) > 0 ||
		strings.Contains(strings.Join(stateList(constants.TheftSubListKey), ","), crypto.AddressToHex(addr))
}

// theftAckedNonce is the nonce up to which the owner acknowledged generation
// gen's theft (ok=false: never).
func theftAckedNonce(gen uint32) (uint64, bool) {
	return stateUint(constants.TheftAckPrefix + strconv.FormatUint(uint64(gen), 10))
}

// recordTheftEvidence keeps the highest proven nonce of gen since the last clear.
func recordTheftEvidence(gen uint32, nonce uint64) {
	g := strconv.FormatUint(uint64(gen), 10)
	if cur, ok := stateUint(constants.TheftEvidencePrefix + g); !ok || nonce > cur {
		sdk.StateSetObject(constants.TheftEvidencePrefix+g, strconv.FormatUint(nonce, 10))
	}
	stateListAdd(constants.TheftEvidenceListKey, g)
}

func stateUint(key string) (uint64, bool) {
	s := sdk.StateGetObject(key)
	if s == nil || *s == "" {
		return 0, false
	}
	n, err := strconv.ParseUint(*s, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// stateList reads a comma-separated list (empty or missing: none).
func stateList(key string) []string {
	s := sdk.StateGetObject(key)
	if s == nil || *s == "" {
		return nil
	}
	return strings.Split(*s, ",")
}

func stateListAdd(key, item string) {
	cur := stateList(key)
	for _, c := range cur {
		if c == item {
			return
		}
	}
	sdk.StateSetObject(key, strings.Join(append(cur, item), ","))
}

// haltForSubstitutedSpend sets the theft halt for a proven same-nonce
// substitution (EVM-THEFT-NONCE-SUBSTITUTION-1): a transaction signed by a
// vault generation at a nonce the bridge authorized, whose content is not what
// the bridge authorized there. The caller has already verified the inclusion
// proof against a stored header, the chain id, the nonce and the signer, so
// the report cannot be forged without the vault key. Like
// reportUnauthorizedSpend it moves no funds, is permissionless and is not
// pause-gated; clearing it is the owner's clearTheftHalt.
//
// It reports true once the owner has cleared this exact substitution: the number
// is spent, so the caller closes what waited at it.
func haltForSubstitutedSpend(kind string, nonce uint64, addr [20]byte, block uint64, why string) bool {
	id := kind + constants.DirPathDelimiter + crypto.AddressToHex(addr) + constants.DirPathDelimiter + strconv.FormatUint(nonce, 10)
	// THEFT-CLEAR-REARM-1: the owner cleared this exact substitution already.
	if s := sdk.StateGetObject(constants.TheftSubPrefix + id); s != nil && *s == "a" {
		sdk.Log("security|evm-theft-halt|substituted-" + kind + "|acknowledged|addr=" + crypto.AddressToHex(addr) +
			"|nonce=" + strconv.FormatUint(nonce, 10) + "|block=" + strconv.FormatUint(block, 10))
		return true
	}
	stateListAdd(constants.TheftSubListKey, id)
	sdk.StateSetObject(constants.TheftHaltKey, "1")
	sdk.Log("security|evm-theft-halt|substituted-" + kind + "|addr=" + crypto.AddressToHex(addr) +
		"|nonce=" + strconv.FormatUint(nonce, 10) + "|block=" + strconv.FormatUint(block, 10) + "|why=" + why)
	return false
}
