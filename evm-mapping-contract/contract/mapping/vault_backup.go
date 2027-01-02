package mapping

import (
	"encoding/hex"
	"strconv"

	"evm-mapping-contract/contract/constants"
	ce "evm-mapping-contract/contract/contracterrors"
	"evm-mapping-contract/contract/crypto"
	"evm-mapping-contract/contract/rlp"
	"evm-mapping-contract/sdk"
)

// The vault's way out when its key can no longer sign, as the BTC vault's backup key:
// the vault's address carries the code of l1-deposit/src/VaultBackup.sol (EIP-7702).
// As there, a vault has it from the start: the new key signs for it with the address's
// first number, 0, and the vault is put into use once Ethereum shows it. Nothing is at
// the address before that, and nothing waits for it. A vault already in use and a
// bridge's first one get none, the next one does.

func backupKey(gen uint32) string {
	return constants.VaultBackupPrefix + strconv.FormatUint(uint64(gen), 10)
}

func backupProvenKey(gen uint32) string {
	return constants.VaultBackupProvenPrefix + strconv.FormatUint(uint64(gen), 10)
}

func stateText(key string) string {
	if s := sdk.StateGetObject(key); s != nil {
		return *s
	}
	return ""
}

// firstNonce is the first number of generation gen's address that a withdrawal can use:
// 1 when its backup took number 0.
func firstNonce(gen uint32) uint64 {
	if stateText(backupProvenKey(gen)) != "" {
		return 1
	}
	return 0
}

// startNonces starts the withdrawal numbers, cleared before, for generation gen's address.
func startNonces(gen uint32) {
	if n := firstNonce(gen); n > 0 {
		SetConfirmedNonce(n)
		SetPendingNonce(n)
	}
}

// backupDigest is what the key signs: keccak256(0x05 || rlp([chain, contract, nonce])).
func backupDigest(chainId uint64, addr [20]byte, nonce uint64) []byte {
	return crypto.Keccak256(append([]byte{0x05},
		rlp.EncodeList(rlp.EncodeUint64(chainId), rlp.EncodeAddress(addr), rlp.EncodeUint64(nonce))...))
}

// authorizedCode reports whether code (a hash) is the backup the bridge had generation
// gen's key sign for.
func authorizedCode(gen uint32, code string) bool {
	addr, err := crypto.HexToAddress(stateText(backupKey(gen)))
	return err == nil && code == hex.EncodeToString(crypto.Keccak256(append([]byte{0xef, 0x01, 0x00}, addr[:]...)))
}

// SetVaultBackup names the backup wallet of the vaults made from now on (owner, long
// timelock: it can move a vault's money after its wait). Kept is the address of the
// contract for it.
func SetVaultBackup(wallet string) error {
	a, err := crypto.HexToAddress(wallet)
	if err != nil || a == ([20]byte{}) {
		return ce.NewContractError(ce.ErrInput, "setVaultBackup: wallet must be the backup wallet's address")
	}
	to := crypto.AddressToHex(depositContractAddressFor(a, constants.VaultBackupCreationCode))
	sdk.StateSetObject(constants.VaultBackupKey, to)
	sdk.Log("vaultbackup|named|w=" + crypto.AddressToHex(a) + "|a=" + to)
	return nil
}

// ClearVaultBackup: new vaults get no backup (owner, at once: a key change that cannot
// wait for it).
func ClearVaultBackup() {
	sdk.StateDeleteObject(constants.VaultBackupKey)
	sdk.Log("vaultbackup|cleared")
}

// pendingVault is the new vault not yet in use, and its address.
func pendingVault() (gen uint32, addr [20]byte, err error) {
	vaults, _, _, err := LoadVaultState()
	if err != nil {
		return 0, addr, err
	}
	i := firstVaultWithStatus(vaults, VaultStatusPending)
	if i < 0 {
		return 0, addr, ce.NewContractError(ce.ErrIntent, "no new vault is waiting: a vault gets its backup before it is put into use")
	}
	if isGenesisVault(&vaults[i]) {
		return 0, addr, ce.NewContractError(ce.ErrIntent, "a bridge's first vault gets no backup: put it into use, then change the vault")
	}
	addr, ok := genKeyAddress(vaults[i].Generation)
	if !ok {
		return 0, addr, ce.NewContractError(ce.ErrIntent, "the new vault has no key yet")
	}
	return vaults[i].Generation, addr, nil
}

// HandleAttachBackup has the new vault's key sign for the backup contract. Asked again,
// the same signature is asked for.
func HandleAttachBackup(chainId uint64) (string, error) {
	gen, _, err := pendingVault()
	if err != nil {
		return "", ce.Prepend(err, "attachBackup")
	}
	if firstNonce(gen) > 0 {
		return "attached", nil
	}
	to := stateText(backupKey(gen))
	if to == "" {
		to = stateText(constants.VaultBackupKey)
	}
	a, err := crypto.HexToAddress(to)
	if err != nil {
		return "", ce.NewContractError(ce.ErrInput, "attachBackup: no backup wallet is set")
	}
	sdk.StateSetObject(backupKey(gen), to)
	digest := backupDigest(chainId, a, 0)
	sdk.TssSignKey(VaultKeyName(gen), digest)
	sdk.Log("vaultbackup|attach|g=" + strconv.FormatUint(uint64(gen), 10) + "|a=" + to)
	return hex.EncodeToString(digest), nil
}

// HandleConfirmBackup records that the new vault carries the backup: number 0 used and
// the contract's code at its address. Permissionless, as attestDepositContract: it
// records only what the proof shows.
func HandleConfirmBackup(p *AccountProof) (string, error) {
	gen, vault, err := pendingVault()
	if err != nil {
		return "", ce.Prepend(err, "confirmBackup")
	}
	if stateText(backupKey(gen)) == "" || p == nil {
		return "", ce.NewContractError(ce.ErrInput, "confirmBackup: attachBackup first, then an account proof of the new vault's address")
	}
	used, _, code, err := provenAccountCode(p, vault)
	if err != nil {
		return "", err
	}
	if used == 0 {
		return "", ce.NewContractError(ce.ErrIntent, "confirmBackup: not on Ethereum yet in this block")
	}
	if used != 1 || !authorizedCode(gen, code) {
		return "", ce.NewContractError(ce.ErrIntent, "confirmBackup: the new vault's key signed something else on Ethereum: discardPendingKey, then createKey")
	}
	sdk.StateSetObject(backupProvenKey(gen), strconv.FormatUint(p.BlockHeight, 10))
	sdk.Log("vaultbackup|attached|g=" + strconv.FormatUint(uint64(gen), 10) + "|h=" + strconv.FormatUint(p.BlockHeight, 10))
	return "attached", nil
}

// backupCheck refuses a new generation without the backup the owner names now. Once its
// key was asked to sign, number 0 may be used any time, so another wallet or none means
// another key.
func backupCheck(gen uint32) error {
	named, asked := stateText(constants.VaultBackupKey), stateText(backupKey(gen))
	if asked != "" && asked != named {
		return ce.NewContractError(ce.ErrTransaction,
			"its key signed for another backup wallet than the one named now: discardPendingKey, then createKey")
	}
	if named != "" && firstNonce(gen) == 0 {
		return ce.NewContractError(ce.ErrTransaction,
			"its backup is not on Ethereum yet (attachBackup, then confirmBackup; the bot does both and needs ETH for it); the old generation keeps serving until it is (without one: clearVaultBackup, discardPendingKey, createKey)")
	}
	return nil
}
