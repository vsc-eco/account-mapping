package mapping

import (
	"math/big"
	"strconv"
	"strings"

	"evm-mapping-contract/contract/constants"
	ce "evm-mapping-contract/contract/contracterrors"
	"evm-mapping-contract/contract/crypto"
	"evm-mapping-contract/sdk"
)

// A late deposit is at a vault that was replaced. It is booked to that vault (the sweep
// comes for it) and held until its money is in the vault in use; the next map of it then
// does what the depositor's instructions say, once. As the BTC contract (paidAfterReplaced).

// errNotSwept refuses the map of a held deposit whose money is still at the old vault.
// The bot looks for this text.
var errNotSwept = ce.NewContractError(ce.ErrInput, "not swept yet: this deposit is still at a replaced vault, map it again after the sweep")

// afterReplaced: the deposit at the matched vault was mined after that vault was replaced.
func (t *depositTargetSet) afterReplaced() bool {
	g := t.find(t.matched)
	return g != nil && isSupersededStatus(g.Status) && t.l1 > uint64(g.RetiredHeight)
}

// isLate: mined after the vault was replaced, or not mapped before the vault was emptied
// (InactiveHeight stays set).
func (t *depositTargetSet) isLate() bool {
	g := t.find(t.matched)
	return t.afterReplaced() || g != nil && isSupersededStatus(g.Status) && g.InactiveHeight != 0
}

// heldMark is what has to be swept before the deposit in this observed slot is paid out
// (sweptUpTo), 0 when it is not held. The slot of a held deposit reads "h<mark>", not "1".
func heldMark(block uint64, txHash [32]byte, index uint16) uint64 {
	s := sdk.StateGetObject(observedEntryKey(block, txHash, index))
	if s == nil || !strings.HasPrefix(*s, "h") {
		return 0
	}
	n, _ := strconv.ParseUint((*s)[1:], 10, 64)
	return n
}

// holdLate books and holds a late deposit, and reports whether it did: false when the
// deposit is not late or its money is in the vault in use already.
//
// An ETH sweep sends the whole balance proven at a block, so a deposit waits for a sweep
// proven at or after its own. A token sweep sends what was booked when it was built, so a
// deposit waits for one numbered from now on.
func (t *depositTargetSet) holdLate(req *VerificationRequest, txHash [32]byte, index uint16, sender [20]byte, asset string, amount *big.Int) bool {
	if !t.isLate() {
		return false
	}
	gen, mark := t.find(t.matched).Generation, t.l1
	if asset != constants.NativeAsset {
		mark = SweepNonce(gen) + 1
	}
	if mark <= sweptUpTo(gen, asset) {
		return false
	}
	IncBalance(constants.LateDepositHoldAccount, asset, amount)
	TrackDeposit(asset, amount, new(big.Int))
	t.book(asset, amount)
	MarkObserved(req.BlockHeight, txHash, index)
	sdk.StateSetObject(observedEntryKey(req.BlockHeight, txHash, index), "h"+strconv.FormatUint(mark, 10))
	sdk.Log("maphold|f=" + crypto.AddressToHex(sender) + "|a=" + amount.String() + "|as=" + strings.ToLower(asset) +
		"|bn=" + strconv.FormatUint(req.BlockHeight, 10) + "|ti=" + strconv.FormatUint(uint64(req.TxIndex), 10) +
		"|i=" + strconv.FormatUint(uint64(index), 10) + "|g=" + strconv.FormatUint(uint64(gen), 10) + "|m=" + strconv.FormatUint(mark, 10))
	return true
}

// takeHeld takes a held deposit off the hold once its money is in the vault in use. Its
// slot is "1" from here on: it is paid once.
func (t *depositTargetSet) takeHeld(mark uint64, req *VerificationRequest, txHash [32]byte, index uint16, asset string, amount *big.Int) error {
	g := t.find(t.matched)
	if g == nil || mark > sweptUpTo(g.Generation, asset) {
		return errNotSwept
	}
	if !DecBalance(constants.LateDepositHoldAccount, asset, amount) {
		return ce.NewContractError(ce.ErrStateAccess, "the hold for late deposits is below this deposit")
	}
	sdk.StateSetObject(observedEntryKey(req.BlockHeight, txHash, index), "1")
	return nil
}

// creditedCustody is the booked custody without the deposits still held here.
func creditedCustody(asset string) *big.Int {
	return new(big.Int).Sub(GetSupply(asset).Active, GetBalance(constants.LateDepositHoldAccount, asset))
}

func sweptUpToKey(gen uint32, asset string) string {
	return constants.SweptUpToPrefix + strconv.FormatUint(uint64(gen), 10) + constants.DirPathDelimiter + asset
}

// sweptUpTo is how far generation gen's asset has reached the vault in use: for ETH the
// block of the last settled sweep's balance proof, for a token that sweep's number + 1.
func sweptUpTo(gen uint32, asset string) uint64 {
	n, _ := stateUint(sweptUpToKey(gen, asset))
	return n
}

// noteSwept moves sweptUpTo. Not for a generation with a proven report.
func noteSwept(gen uint32, asset string, upTo uint64) {
	if upTo > sweptUpTo(gen, asset) && theftProvenNonce(gen) == 0 {
		sdk.StateSetObject(sweptUpToKey(gen, asset), strconv.FormatUint(upTo, 10))
	}
}

// noteSweep is noteSwept for a settled sweep that paid the vault in use.
func noteSweep(r *SweepRecord) {
	v, ok := ActiveVault()
	if !ok {
		return
	}
	if addr, ok := GenAddress(&v); !ok || !strings.EqualFold(crypto.AddressToHex(addr), r.To) {
		return
	}
	upTo := r.Nonce + 1
	if r.Kind == sweepKindETH {
		upTo, _ = ethSweptProofBlock(r.Gen)
	}
	noteSwept(r.Gen, r.Asset, upTo)
}

// heldMark is the package's heldMark for a deposit at a replaced vault; one at the vault in
// use is never held, and its map reads nothing more than before.
func (t *depositTargetSet) heldMark(block uint64, txHash [32]byte, index uint16) uint64 {
	if !t.isLate() {
		return 0
	}
	return heldMark(block, txHash, index)
}
