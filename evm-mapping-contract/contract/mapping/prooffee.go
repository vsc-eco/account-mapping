package mapping

import (
	"encoding/hex"
	"math/big"
	"strconv"
	"strings"

	"evm-mapping-contract/contract/constants"
	ce "evm-mapping-contract/contract/contracterrors"
	"evm-mapping-contract/sdk"
)

// ProofFee is asset's proving fee in its smallest unit, 0 when unset.
func ProofFee(asset string) *big.Int {
	if v := sdk.StateGetObject(constants.ProofFeePrefix + asset); v != nil {
		if n, ok := new(big.Int).SetString(*v, 10); ok && n.Sign() > 0 {
			return n
		}
	}
	return new(big.Int)
}

// SetProofFee sets asset's proving fee; 0 removes it.
func SetProofFee(asset string, fee *big.Int) {
	if fee.Sign() <= 0 {
		sdk.StateDeleteObject(constants.ProofFeePrefix + asset)
		return
	}
	sdk.StateSetObject(constants.ProofFeePrefix+asset, fee.String())
}

// MaxProofFee is the highest proving fee setProofFee takes for an asset: half
// its smallest creditable deposit (a bound kept from when deposits paid it;
// since DEPOSIT-FREE-1 only withdrawals do).
func MaxProofFee(minDeposit *big.Int) *big.Int {
	return new(big.Int).Div(minDeposit, big.NewInt(2))
}

// DEPOSIT-FREE-1: deposits pay no proving fee (they are credited in full, as
// on the BTC bridge); the fee is charged on withdrawals only.

// chargeWithdrawalProofFee moves asset's proving fee from payer to
// ProofFeeRecipient (a Magi transfer; supply is unchanged). The caller checks
// beforehand that payer holds it on top of the withdrawal's debit. It is not
// refunded if the withdrawal is later refunded or cancelled.
func chargeWithdrawalProofFee(payer, asset string, fee *big.Int) error {
	if fee.Sign() <= 0 {
		return nil
	}
	if !DecBalance(payer, asset, fee) {
		return ce.NewContractError(ce.ErrBalance, "insufficient balance for the proving fee")
	}
	IncBalance(constants.ProofFeeRecipient, asset, fee)
	sdk.Log("prooffee|withdrawal|f=" + payer + "|a=" + asset + "|s=" + fee.String())
	return nil
}

// ProofFeeFloor is the smallest creditable deposit of asset ("eth" or a
// registered token's symbol), which bounds its proving fee; nil for an asset
// the bridge does not hold.
func ProofFeeFloor(asset string) *big.Int {
	if asset == constants.NativeAsset {
		return big.NewInt(constants.MinETHDeposit)
	}
	ref := sdk.StateGetObject(constants.TokenSymbolPrefix + asset)
	if ref == nil {
		return nil
	}
	parts := strings.SplitN(*ref, constants.DirPathDelimiter, 2)
	if len(parts) != 2 {
		return nil
	}
	chainId, err := strconv.ParseUint(parts[0], 10, 64)
	raw, herr := hex.DecodeString(parts[1])
	if err != nil || herr != nil || len(raw) != 20 {
		return nil
	}
	var addr [20]byte
	copy(addr[:], raw)
	info := getTokenInfo(chainId, addr)
	if info == nil || info.Symbol != asset {
		return nil
	}
	return big.NewInt(info.MinDeposit())
}

// TokenGasRate is the price of 1 ETH in symbol's smallest units, 0 when unset
// (A11): proven from the token's price feed (token_rate.go) or set by the owner.
func TokenGasRate(symbol string) *big.Int {
	if v := sdk.StateGetObject(constants.TokenGasRatePrefix + symbol); v != nil {
		if n, ok := new(big.Int).SetString(*v, 10); ok && n.Sign() > 0 {
			return n
		}
	}
	return new(big.Int)
}

// SetTokenGasRate sets symbol's rate; 0 removes it.
func SetTokenGasRate(symbol string, rate *big.Int) {
	if rate.Sign() <= 0 {
		sdk.StateDeleteObject(constants.TokenGasRatePrefix + symbol)
		return
	}
	sdk.StateSetObject(constants.TokenGasRatePrefix+symbol, rate.String())
}

// tokenGasFee is what an ERC-20 withdrawal of symbol pays in the token for
// gasWei of L1 gas the ETH reserve fronts (A11): gasWei at the token's rate,
// rounded up.
//
// With an owner-set rate it is at most half the token's minimum withdrawal (as
// the proving fee is bounded), so a stale or wrong rate cannot take more; above
// that the reserve carries the rest, as it carried all of it before. A proven
// rate (a feed with at least one proof) needs no such bound, and it made the reserve pay for
// every payout in a gas spike: the fee is then what the gas costs, as an ETH
// payout's is, within the withdrawal's max_fee.
func tokenGasFee(symbol string, gasWei *big.Int, minWithdrawal int64) *big.Int {
	rate := TokenGasRate(symbol)
	if rate.Sign() == 0 || gasWei.Sign() <= 0 {
		return new(big.Int)
	}
	fee := weiInToken(gasWei, rate)
	if feed, _ := GetTokenRateFeed(symbol); feed.Block > 0 {
		return fee
	}
	return minBig(fee, big.NewInt(minWithdrawal/2))
}
