package main

import (
	"fmt"
	"strings"
	"testing"

	"evm-mapping-contract/contract/admin"
	"evm-mapping-contract/contract/constants"
	"evm-mapping-contract/contract/mapping"
	"evm-mapping-contract/sdk"
)

func adminCall(action, payload string) (abort interface{}) {
	defer func() { abort = recover() }()
	dispatchAdmin(action, []byte(payload))
	return nil
}

// The verifier stays replaceable: neither an open withdrawal nor the
// pause holds it in place.
func TestSetVerifier_NotHeldByAWithdrawalOrThePause(t *testing.T) {
	sdk.ResetTestStateStore()
	sdk.StateSetObject(constants.VerifierContractIdKey, "vsc1bad")
	mapping.Enqueue(mapping.QueuedWithdrawal{})
	sdk.StateSetObject(constants.PausedKey, "1")
	if a := adminCall("setVerifierContract", `{"contract_id":"vsc1good"}`); a != nil {
		t.Fatalf("refused: %v", a)
	}
	if v := sdk.StateGetObject(constants.VerifierContractIdKey); v == nil || *v != "vsc1good" {
		t.Fatalf("verifier %v", v)
	}
}

// Go's JSON reader takes any spelling of a key and the last one wins, so a field
// is named once, in one spelling.
func TestPropose_RefusesAKeyThatIsNotInSmallLetters(t *testing.T) {
	sdk.ResetTestStateStore()
	for _, k := range []string{"contract_id", "Contract_id", "CONTRACT_ID", "\u017fymbol", "to\u212aen"} {
		p := fmt.Sprintf(`{"contract_id":"vsc1reviewed",%q:"vsc1other"}`, k)
		if _, err := admin.Propose("setVerifierContract", []byte(p), "hive:owner", 1); err == nil || !strings.Contains(err.Error(), "small letters") {
			t.Errorf("%s: %v", p, err)
		}
	}
	for _, p := range []string{
		`{"proof":{"type":"reverted_receipt","Type":"theft_cleared"}}`,
		`{"proof":{"type":"reverted_receipt","type":"theft_cleared"}}`,
		`{"proof":{"type":"reverted_receipt","typ\u0065":"theft_cleared"}}`,
		`{"proof":{"type":"reverted_receipt"},"proof" : {"type":"theft_cleared"}}`,
		`[{"a":1,"a":2}]`,
		`{"\"":1,"contract_id":"vsc1reviewed","contract_id":"vsc1other"}`, // shifts the count of the quotes
	} {
		if _, err := admin.Propose("clearNonce", []byte(p), "hive:owner", 1); err == nil {
			t.Errorf("taken: %s", p)
		}
	}
	for _, p := range []string{`{"contract_id":"vsc1Reviewed"}`, "vsc1BqoXD32CWWx9UBfh18TnN7Es85RBut2Uhr"} {
		if _, err := admin.Propose("setVerifierContract", []byte(p), "hive:owner", 1); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

// The number a signer reads is the one that runs.
func TestOwnerInput_NamesOneProposal(t *testing.T) {
	read := func(in string) (id uint64, abort interface{}) {
		defer func() { abort = recover() }()
		var req admin.IdRequest
		ownerInput(&in, &req)
		return req.ProposalId, nil
	}
	if id, abort := read(`{ "proposal_id" : 7 }`); id != 7 || abort != nil {
		t.Errorf("%d %v", id, abort)
	}
	for _, in := range []string{`{"proposal_id":7,"Proposal_Id":8}`, `{"proposal_id":7,"proposal_id":8}`, `{"proposal_id":7,"\u0070roposal_id":8}`, `{"\"":1,"proposal_id":7,"proposal_id":8}`, `{"proposal_id":7`} {
		if id, abort := read(in); abort == nil {
			t.Errorf("%s runs %d", in, id)
		}
	}
}

// The owner's calls that run at once read their input the same way.
func TestOwnerInput_WriteOffAndRetry(t *testing.T) {
	const owner = "hive:owner"
	sdk.ResetTestState()
	sdk.SetTestEnvKey("contract.owner", owner)
	sdk.SetTestCaller(owner)
	defer sdk.ResetTestState()
	in := `{"gen":1,"symbol":"USDC","gen":2}`
	for name, f := range map[string]func(*string) *string{"writeOffToken": writeOffToken, "retryTokenSweep": retryTokenSweep} {
		func() {
			defer func() {
				if a := fmt.Sprint(recover()); !strings.Contains(a, "named once") {
					t.Errorf("%s: %s", name, a)
				}
			}()
			f(&in)
		}()
	}
}
