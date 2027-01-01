package mapping

import (
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"strconv"
	"strings"

	"evm-mapping-contract/contract/blocklist"
	"evm-mapping-contract/contract/constants"
	ce "evm-mapping-contract/contract/contracterrors"
	"evm-mapping-contract/contract/crypto"
	"evm-mapping-contract/contract/mpt"
	"evm-mapping-contract/contract/rlp"
	"evm-mapping-contract/sdk"
)

// TOKEN-RATE-1: the price of ETH in a registered token (USDC), read from
// Ethereum instead of set by hand.
//
// A token withdrawal pays its L1 gas and its proving fee in the token, so the
// bridge needs the token's price in ETH. The owner used to set it
// (setTokenGasRate) and it aged: on 12-24 it stood at 1,800 with ETH at 1,528,
// and every USDC payout paid 18% too much gas. THORChain prices its gas from its
// own pools (manager_gas_current.go); the bridge has none, so it reads the
// Uniswap v3 pool of the pair, whose price is one storage word of the pool
// contract, proven against a stored (ZK-verified) header like a custody proof:
//
//   1. updateTokenRate {symbol, account}: the pool contract's account proof
//      gives its storage root at that header.
//   2. updateTokenRate {symbol, block_height, storage_proof}: the pool's price
//      word, proven against that root, sets the rate.
//
// (Both proofs do not fit one 8 KB call on mainnet; a call may carry both when
// they do.) Anyone may call it: the proof decides, not the caller. What a
// caller could choose is WHICH header, so a price only ever moves to a newer
// block, no older than a withdrawal's pricing header may be, and by at most
// TokenRateMaxStepPct a time. A pool pushed for one block (which its attacker
// pays for and arbitrage takes back) then moves a withdrawal's cents of gas by
// that much until the next update, and a real move of any size is followed in
// steps. The step is a clamp and not a refusal so that a feed that fell behind
// always catches up by itself.
//
// Each update also sets the token's proving fee to the ETH proving fee at the
// new rate: it pays for the same proof, and was a second price set by hand.
//
// The owner names the pool once per token (setTokenRateFeed, operational
// timelock). While a feed is set the owner cannot set the rate or the token's
// proving fee by hand; removing the feed gives both back.

// TokenRateFeed is where a token's price is read, and what was read last.
type TokenRateFeed struct {
	Pool [20]byte
	// Slot is the storage slot whose low 160 bits are the pool's sqrtPriceX96
	// (Uniswap v3: 0).
	Slot uint64
	// EthIsToken0 says the pool's token0 is WETH (the lower address of the
	// pair); false for USDC, whose address is below WETH's.
	EthIsToken0 bool
	// Block is the L1 block of the rate in force, 0 before the first update.
	Block uint64
	// RootBlock / Root: the pool's storage root proven for the next update.
	RootBlock uint64
	Root      [32]byte
}

// SetTokenRateFeedParams is setTokenRateFeed's payload. An empty pool removes
// the feed; the rate and the proving fee it last set stay until the owner sets
// them.
type SetTokenRateFeedParams struct {
	Symbol      string `json:"symbol"`
	Pool        string `json:"pool"`
	Slot        uint64 `json:"slot"`
	EthIsToken0 bool   `json:"eth_is_token0"`
}

// UpdateTokenRateParams: Account (step 1) and/or StorageProof at BlockHeight
// (step 2).
type UpdateTokenRateParams struct {
	Symbol       string        `json:"symbol"`
	Account      *AccountProof `json:"account,omitempty"`
	BlockHeight  uint64        `json:"block_height,omitempty"`
	StorageProof string        `json:"storage_proof,omitempty"` // base64, concatenated storage-trie nodes
}

func tokenRateFeedKey(symbol string) string {
	return constants.TokenRateFeedPrefix + symbol
}

// GetTokenRateFeed returns a token's price feed, if it has one.
func GetTokenRateFeed(symbol string) (TokenRateFeed, bool) {
	v := sdk.StateGetObject(tokenRateFeedKey(symbol))
	if v == nil {
		return TokenRateFeed{}, false
	}
	f := strings.Split(*v, "|")
	if len(f) != 6 {
		return TokenRateFeed{}, false
	}
	pool, err1 := hex.DecodeString(f[0])
	slot, err2 := strconv.ParseUint(f[1], 10, 64)
	block, err3 := strconv.ParseUint(f[3], 10, 64)
	rootBlock, err4 := strconv.ParseUint(f[4], 10, 64)
	root, err5 := hex.DecodeString(f[5])
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil || len(pool) != 20 || len(root) != 32 {
		return TokenRateFeed{}, false
	}
	feed := TokenRateFeed{Slot: slot, EthIsToken0: f[2] == "1", Block: block, RootBlock: rootBlock}
	copy(feed.Pool[:], pool)
	copy(feed.Root[:], root)
	return feed, true
}

func putTokenRateFeed(symbol string, f TokenRateFeed) {
	side := "0"
	if f.EthIsToken0 {
		side = "1"
	}
	sdk.StateSetObject(tokenRateFeedKey(symbol), hex.EncodeToString(f.Pool[:])+"|"+strconv.FormatUint(f.Slot, 10)+"|"+side+"|"+
		strconv.FormatUint(f.Block, 10)+"|"+strconv.FormatUint(f.RootBlock, 10)+"|"+hex.EncodeToString(f.Root[:]))
}

// HasTokenRateFeed reports whether symbol's rate comes from proofs.
func HasTokenRateFeed(symbol string) bool {
	_, ok := GetTokenRateFeed(symbol)
	return ok
}

// SetTokenRateFeed names the pool a registered token's price is read from. The
// token needs a rate first: every update moves the rate in force by a bounded
// step, so there is no first price taken from one block unchecked.
func SetTokenRateFeed(p *SetTokenRateFeedParams) error {
	if p == nil {
		return ce.NewContractError(ce.ErrInput, "setTokenRateFeed: payload required")
	}
	if t, _ := TokenBySymbol(p.Symbol); t == nil {
		return ce.NewContractError(ce.ErrInput, "setTokenRateFeed: "+p.Symbol+" is not a registered token")
	}
	if p.Pool == "" {
		sdk.StateDeleteObject(tokenRateFeedKey(p.Symbol))
		return nil
	}
	pool, err := crypto.HexToAddress(p.Pool)
	if err != nil || pool == ([20]byte{}) {
		return ce.NewContractError(ce.ErrInput, "setTokenRateFeed: bad pool address")
	}
	if TokenGasRate(p.Symbol).Sign() == 0 {
		return ce.NewContractError(ce.ErrInput, "setTokenRateFeed: "+p.Symbol+" has no rate to start from (setTokenGasRate first)")
	}
	putTokenRateFeed(p.Symbol, TokenRateFeed{Pool: pool, Slot: p.Slot, EthIsToken0: p.EthIsToken0})
	return nil
}

// HandleUpdateTokenRate moves a token's rate to the price its pool holds at a
// stored header (TOKEN-RATE-1). Permissionless.
func HandleUpdateTokenRate(p *UpdateTokenRateParams) (string, error) {
	if p == nil || p.Symbol == "" || (p.Account == nil && p.StorageProof == "") {
		return "", ce.NewContractError(ce.ErrInput, "updateTokenRate: symbol and account or storage_proof required")
	}
	// Paused is an incident, possibly a suspect header verifier (A04): no price
	// is taken from its headers, and no withdrawal is priced meanwhile.
	if isPaused() {
		return "", ce.NewContractError(ce.ErrIntent, "contract is paused")
	}
	feed, ok := GetTokenRateFeed(p.Symbol)
	if !ok {
		return "", ce.NewContractError(ce.ErrIntent, p.Symbol+" has no price feed (setTokenRateFeed)")
	}
	if p.Account != nil {
		h := p.Account.BlockHeight
		if err := rateBlockUsable(p.Symbol, feed, h); err != nil {
			return "", err
		}
		if feed.RootBlock > h {
			return "", ce.NewContractError(ce.ErrIntent, "the pool's storage root is already proven at block "+
				strconv.FormatUint(feed.RootBlock, 10)+": prove at that block or a newer one")
		}
		root, err := provenStorageRoot(p.Account, feed.Pool)
		if err != nil {
			return "", err
		}
		feed.RootBlock, feed.Root = h, root
		if p.StorageProof == "" {
			putTokenRateFeed(p.Symbol, feed)
			return p.Symbol + " pool storage root at block " + strconv.FormatUint(h, 10) + ": prove the price", nil
		}
		if p.BlockHeight == 0 {
			p.BlockHeight = h
		}
	}
	h := p.BlockHeight
	if h == 0 || feed.RootBlock != h {
		return "", ce.NewContractError(ce.ErrIntent, "no "+p.Symbol+" pool storage root at block "+
			strconv.FormatUint(h, 10)+": prove the pool's account at that block first")
	}
	if err := rateBlockUsable(p.Symbol, feed, h); err != nil {
		return "", err
	}
	word, err := provenStorageWord(feed.Root, feed.Slot, p.StorageProof)
	if err != nil {
		return "", err
	}
	price, err := poolTokenRate(word, feed.EthIsToken0)
	if err != nil {
		return "", err
	}
	old := TokenGasRate(p.Symbol)
	rate := stepRate(old, price)
	// From the first proof on the fee has no upper bound (tokenGasFee), so that
	// proof must confirm the owner's rate: walked down in steps, a mistyped one
	// would overcharge every withdrawal on the way.
	if feed.Block == 0 && rate.Cmp(price) != 0 {
		return "", ce.NewContractError(ce.ErrIntent, "the "+p.Symbol+" rate "+old.String()+" is too far from the proven "+
			price.String()+" to start from: remove the feed, set the rate, name the feed again")
	}
	feed.Block, feed.RootBlock, feed.Root = h, 0, [32]byte{}
	putTokenRateFeed(p.Symbol, feed)
	SetTokenGasRate(p.Symbol, rate)
	fee := proofFeeAtRate(p.Symbol, rate)
	SetProofFee(p.Symbol, fee)
	hs := strconv.FormatUint(h, 10)
	sdk.Log("tokenrate|a=" + p.Symbol + "|v=" + rate.String() + "|p=" + price.String() + "|b=" + hs + "|pf=" + fee.String())
	return p.Symbol + " rate " + rate.String() + " at block " + hs, nil
}

// rateBlockUsable: the header is stored, newer than the block of the rate in
// force, and no older than a withdrawal's pricing header may be.
func rateBlockUsable(symbol string, feed TokenRateFeed, h uint64) error {
	if h <= feed.Block {
		return ce.NewContractError(ce.ErrIntent, "the "+symbol+" rate is already from block "+strconv.FormatUint(feed.Block, 10)+
			": prove a newer one")
	}
	header := blocklist.GetHeader(h)
	if header == nil {
		return ErrBlockNotFound
	}
	if now, ok := blockTime(sdk.GetEnv().Timestamp); ok && now > header.Timestamp && now-header.Timestamp > constants.MaxPricingHeaderAge {
		return ce.NewContractError(ce.ErrIntent, "block "+strconv.FormatUint(h, 10)+" is "+
			strconv.FormatUint(now-header.Timestamp, 10)+"s old: prove a newer one")
	}
	return nil
}

// provenStorageWord is a contract's storage word at slot, proven against its
// storage root. An absent slot is an error here: a pool always has a price, so
// an empty word means a wrong pool or slot.
func provenStorageWord(root [32]byte, slot uint64, proof string) (*big.Int, error) {
	raw, err := base64.StdEncoding.DecodeString(proof)
	if err != nil || len(raw) == 0 {
		return nil, ce.NewContractError(ce.ErrInput, "storage_proof must be base64 (concatenated storage-trie nodes)")
	}
	key := make([]byte, 32)
	new(big.Int).SetUint64(slot).FillBytes(key)
	val, err := mpt.VerifyProof(root, crypto.Keccak256(key), splitProofNodes(raw))
	if err != nil {
		return nil, prefixErr(err, "pool price proof")
	}
	item, n, err := rlp.Decode(val)
	if err != nil || n != len(val) || item.IsList {
		return nil, ce.NewContractError(ce.ErrInput, "pool price proof: bad value")
	}
	word := item.AsBytes()
	if len(word) == 0 || len(word) > 32 {
		return nil, ce.NewContractError(ce.ErrInput, "pool price proof: bad word")
	}
	return new(big.Int).SetBytes(word), nil
}

// poolTokenRate turns a Uniswap v3 slot0 word into the token's units per ETH.
// Its low 160 bits are sqrtPriceX96 = sqrt(token1 / token0) x 2^96, in base
// units of the pair, so token1 per token0 is s^2 / 2^192.
func poolTokenRate(word *big.Int, ethIsToken0 bool) (*big.Int, error) {
	mask := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 160), big.NewInt(1))
	s := new(big.Int).And(word, mask)
	if s.Sign() == 0 {
		return nil, ce.NewContractError(ce.ErrInput, "the pool has no price")
	}
	sq := new(big.Int).Mul(s, s)
	rate := new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)
	if ethIsToken0 {
		rate.Mul(rate, sq)
		rate.Rsh(rate, 192)
	} else {
		rate.Lsh(rate, 192)
		rate.Div(rate, sq)
	}
	if rate.Sign() == 0 {
		return nil, ce.NewContractError(ce.ErrInput, "the pool's price rounds to nothing")
	}
	return rate, nil
}

// stepRate is price, held within TokenRateMaxStepPct of the rate in force.
func stepRate(old, price *big.Int) *big.Int {
	if old.Sign() == 0 {
		return new(big.Int).Set(price) // unreachable: setTokenRateFeed needs a rate and nothing removes it while a feed is set
	}
	step := new(big.Int).Mul(old, big.NewInt(constants.TokenRateMaxStepPct))
	step.Div(step, big.NewInt(100))
	if step.Sign() == 0 {
		step.SetInt64(1)
	}
	if lo := new(big.Int).Sub(old, step); price.Cmp(lo) < 0 {
		return lo
	}
	if hi := new(big.Int).Add(old, step); price.Cmp(hi) > 0 {
		return hi
	}
	return new(big.Int).Set(price)
}

// proofFeeAtRate is the ETH proving fee in the token at rate, rounded up,
// within the bound setProofFee holds the owner to.
func proofFeeAtRate(symbol string, rate *big.Int) *big.Int {
	fee := weiInToken(ProofFee(constants.NativeAsset), rate)
	if floor := ProofFeeFloor(symbol); floor != nil {
		fee = minBig(fee, MaxProofFee(floor))
	}
	return fee
}

// weiInToken is wei in a token's units at rate (units per ETH), rounded up.
func weiInToken(wei, rate *big.Int) *big.Int {
	oneEth := new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)
	v := new(big.Int).Mul(wei, rate)
	v.Add(v, new(big.Int).Sub(oneEth, big.NewInt(1)))
	return v.Div(v, oneEth)
}
