package mapping

import (
	"math/big"
	"strconv"
	"strings"

	"evm-mapping-contract/contract/crypto"
	"evm-mapping-contract/sdk"
)

// DEPOSIT-LOG-1 (owner 11-21: "altera isnt showing EVM transactions at all"):
// a credited deposit leaves no record that names its receiver, so a wallet
// cannot list it. The BTC bridge logs "map|t=<to>|f=<from>|a=<amount>" on
// every credit and the indexer turns that into btc_mapping_deposit_events;
// this is the same line with the asset and the Ethereum transaction's place
// added:
//
//	map|t=<credited Magi account>|f=<0x sender>|a=<amount, smallest units>|as=<asset>|bn=<L1 block>|ti=<tx index>
//
// The block and index, not a hash: the ERC-20 and MagiDeposit paths prove a
// receipt and key it by a receipt hash (proof.go, deposit_contract.go), not
// the transaction's hash; block + index name the same transaction exactly on
// every path.
//
// Written wherever a deposit reaches an account — the plain ETH, plain ERC-20
// and MagiDeposit paths — INCLUDING one the router swapped away. Only a
// gas-reserve top-up, which credits nobody, writes nothing.
//
// DEPOSIT-LOG-2 (2026-12-09): a swap-routed deposit used to write no line at
// all. The reasoning was that "the router's swap records it" — true of the
// amounts, but the router's event says nothing about an Ethereum deposit, and
// the only place this account is named is a ledger entry on a transaction the
// bridge operator signed. So a user who bridged ETH straight into HBD could
// not find the deposit by recipient at all. Proven on mainnet: the map at
// Magi block 112370740 (L1 26591891) emitted an EMPTY log set.
//
// `swapped` marks that case, adding a 7th field:
//
//	map|t=…|f=…|a=…|as=…|bn=…|ti=…|sw=1
//
// It is appended, never inserted, so every existing consumer keeps reading the
// first six fields at the positions it already knows.
//
// 🔑 On a swapped line `amount`/`asset` are what was PAID IN on Ethereum and
// `to` is who the swap paid OUT to — no account's balance moved in `asset`.
// A consumer must not read it as a balance credit; the settled output is the
// router's own swap event on the same transaction.
func logDepositCredit(to string, from [20]byte, amount *big.Int, asset string, l1Block, txIndex uint64, swapped bool) {
	// The identity as the balance is keyed (balanceKey: CanonicalIdentity), so
	// a lower-case or 0X-prefixed did:pkh:eip155 is listed under the account
	// it credited; a '|' or line break cannot add or shift fields.
	to = logField(crypto.CanonicalIdentity(to))
	line := "map|t=" + to + "|f=" + crypto.AddressToHex(from) + "|a=" + amount.String() +
		"|as=" + strings.ToLower(asset) + "|bn=" + strconv.FormatUint(l1Block, 10) +
		"|ti=" + strconv.FormatUint(txIndex, 10)
	if swapped {
		line += "|sw=1"
	}
	sdk.Log(line)
}

// logDepositOutcome writes the deposit line for whichever way routeDeposit
// went, so no caller has to remember the swap case.
//
// routeDeposit returns a destination for every outcome EXCEPT a swap it
// dispatched, where it returns "" because the router already moved the funds.
// That empty destination is exactly the case that went unlogged, so it is
// handled here rather than left to each of the three deposit paths.
func logDepositOutcome(dest string, instructions []string, from [20]byte, amount *big.Int, asset string, l1Block, txIndex uint64) {
	if dest != "" {
		logDepositCredit(dest, from, amount, asset, l1Block, txIndex, false)
		return
	}
	// Read the recipient back through the SAME parser routeDeposit used, so the
	// two can never disagree about who the swap paid.
	if to := swapRecipient(instructions); to != "" {
		logDepositCredit(to, from, amount, asset, l1Block, txIndex, true)
	}
}

// logField keeps one value inside its field of a "|"-delimited log line.
func logField(v string) string {
	return strings.Map(func(r rune) rune {
		if r == '|' || r == '\n' || r == '\r' {
			return ' '
		}
		return r
	}, v)
}
