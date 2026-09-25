"""Independent Solidity-log fixtures for timeout quorum and atomic reselection."""

import copy

import pytest
from eth_utils import keccak

from vita_fl_td.quorum import QuorumEvidenceError, audit_timeout_quorum

MEMBERS = [f"0x{number:040x}" for number in range(1, 7)]
FAILED, REPLACEMENT = MEMBERS[:2]
SELECTOR = "0x" + "ab" * 20
GM = "0x" + "cd" * 20
IDENTITY = {"aggregator_selection": SELECTOR, "gm_storage": GM}


def word(value):
    number = int(value, 16) if isinstance(value, str) else value
    return "0x" + number.to_bytes(32, "big").hex()


def event(signature, indexed, *, block, tx, log_index=0, data="0x", tx_index=0):
    return {
        "address": SELECTOR,
        "topics": ["0x" + keccak(text=signature).hex(), *(word(value) for value in indexed)],
        "data": data,
        "blockNumber": hex(block),
        "transactionIndex": hex(tx_index),
        "logIndex": hex(log_index),
        "transactionHash": word(tx),
    }


def vote_events(*, same_block=False):
    votes = [
        event(
            "AggregatorTimeoutReported(uint256,address,address,uint256,uint256)",
            [1, reporter, FAILED],
            block=18 if same_block else 15 + count,
            tx=1000 + count,
            tx_index=count - 1 if same_block else 0,
            log_index=count - 1 if same_block else 0,
            data="0x" + (count.to_bytes(32, "big") + (3).to_bytes(32, "big")).hex(),
        )
        for count, reporter in enumerate(MEMBERS[1:4], 1)
    ]
    threshold = votes[-1]
    transition = {
        "block": 18,
        "tx": 1003,
        "tx_index": int(threshold["transactionIndex"], 16),
    }
    return votes + [
        event(
            "RoundAborted(uint256,address,address)",
            [1, FAILED, REPLACEMENT],
            log_index=3 if same_block else 1,
            **transition,
        ),
        event(
            "AggregatorSelected(address,address,uint256,uint256)",
            [FAILED, REPLACEMENT, 2],
            log_index=4 if same_block else 2,
            data=word(18),
            **transition,
        ),
    ]


class ContractSnapshots:
    """A read-only contract/RPC boundary with independently configured facts."""

    def __init__(self):
        self.calls = []
        self.blocks = []
        self.eligible_count = 5
        self.required_count = 3
        self.threshold_percent = 60
        self.stored_count = 3
        self.reported = {member: True for member in MEMBERS[1:]}
        self.eligible = {member: True for member in MEMBERS[1:]}
        self.aborted = {SELECTOR: True, GM: True}
        self.completed = False
        self.historical_aggregator = FAILED
        self.historical_aborted = False
        self.historical_completed = False

    def call(self, address, signature, output_types, args=(), input_types=(), block="latest"):
        self.calls.append((address, signature, tuple(args), tuple(input_types), block))
        if signature == "timeoutEligibleReporterCount(uint256,address)":
            assert args == (1, FAILED)
            return [self.eligible_count]
        if signature == "timeoutRequiredReportCount(uint256,address)":
            return [self.required_count]
        if signature == "timeoutReportThresholdPercent()":
            return [self.threshold_percent]
        if signature == "timeoutReportCount(uint256,address)":
            return [self.stored_count]
        if signature == "timeoutReported(uint256,address,address)":
            return [self.reported.get(args[-1], False)]
        if signature == "timeoutReporterEligible(uint256,address,address)":
            return [self.eligible.get(args[-1], False)]
        if signature == "getCurrentAggregator()":
            assert int(block, 16) < 18
            return [self.historical_aggregator]
        if signature == "roundAborted(uint256)":
            return [self.historical_aborted if int(block, 16) < 18 else self.aborted[address]]
        if signature == "roundCompleted(uint256)":
            return [self.historical_completed if int(block, 16) < 18 else self.completed]
        raise AssertionError(f"unexpected contract call: {signature}")

    def rpc(self, method, args):
        assert method == "eth_getBlockByNumber"
        assert args[1] is False
        self.blocks.append(args[0])
        return {"timestamp": hex(1_800_000_000 + int(args[0], 16))}


def audit(chain=None, events=None, *, roster=MEMBERS):
    return audit_timeout_quorum(
        chain or ContractSnapshots(),
        IDENTITY,
        vote_events() if events is None else events,
        round_number=1,
        failed_aggregator=FAILED,
        roster=roster,
        block="0x20",
    )


def test_every_vote_is_distinct_and_bound_to_contract_and_atomic_transition():
    chain = ContractSnapshots()
    result = audit(chain)
    assert result["eligible_reporters"] == 5
    assert result["threshold_percent"] == 60
    assert result["required_reports"] == result["report_count"] == 3
    assert [vote["report_count"] for vote in result["votes"]] == [1, 2, 3]
    assert [vote["reporter"] for vote in result["votes"]] == MEMBERS[1:4]
    assert [vote["quorum_reached"] for vote in result["votes"]] == [False, False, True]
    assert (
        result["transaction_hash"]
        == result["abort_transaction_hash"]
        == result["reselection_transaction_hash"]
        == word(1003)
    )
    assert result["failed_aggregator"] == FAILED and result["new_aggregator"] == REPLACEMENT
    assert result["below_quorum_preserved"] is True
    assert [sample["block_number"] for sample in result["below_quorum_state_samples"]] == [16, 17]
    assert result["block_timestamp_unix_seconds"] == 1_800_000_018
    assert result["timing_basis"] == "chain-block-timestamp"
    assert not any("elapsed" in key or "duration" in key for key in result)
    snapshot_calls = [call for call in chain.calls if call[1].startswith("timeout")]
    assert all(call[-1] == "0x20" for call in snapshot_calls)
    assert {call[2][-1] for call in snapshot_calls if call[1].startswith("timeoutReporterEligible")} == set(
        MEMBERS[1:4]
    )


def test_unsorted_rpc_logs_are_ordered_by_block_transaction_and_log():
    events = vote_events()
    result = audit(events=list(reversed(events)))
    assert [vote["report_count"] for vote in result["votes"]] == [1, 2, 3]


def test_same_block_votes_use_event_order_without_inventing_historical_snapshots():
    chain = ContractSnapshots()
    result = audit(chain, vote_events(same_block=True))
    assert [vote["transaction_index"] for vote in result["votes"]] == [0, 1, 2]
    assert result["below_quorum_state_samples"] == []
    assert not any(call[1] == "getCurrentAggregator()" for call in chain.calls)


@pytest.mark.parametrize("missing", [0, 1, 2, 3, 4])
def test_no_vote_or_transition_can_be_omitted(missing):
    events = vote_events()
    events.pop(missing)
    with pytest.raises(QuorumEvidenceError):
        audit(events=events)


@pytest.mark.parametrize("counts", [(1, 1, 3), (1, 3, 4), (1, 2, 4), (0, 1, 3)])
def test_threshold_only_or_nonconsecutive_counts_are_insufficient(counts):
    events = vote_events()
    for item, count in zip(events[:3], counts, strict=True):
        item["data"] = "0x" + (count.to_bytes(32, "big") + (3).to_bytes(32, "big")).hex()
    with pytest.raises(QuorumEvidenceError, match="nonconsecutive"):
        audit(events=events)


def test_duplicate_reporters_cannot_form_a_quorum():
    events = vote_events()
    events[1]["topics"][2] = events[0]["topics"][2]
    with pytest.raises(QuorumEvidenceError, match="duplicate timeout reporter"):
        audit(events=events)


@pytest.mark.parametrize("reporter", [FAILED, "0x" + "ff" * 20])
def test_failed_aggregator_or_nonmember_is_not_an_eligible_reporter(reporter):
    events = vote_events()
    events[0]["topics"][2] = word(reporter)
    with pytest.raises(QuorumEvidenceError, match="ineligible timeout reporter"):
        audit(events=events)


@pytest.mark.parametrize("roster", [MEMBERS[:-1], MEMBERS[:-1] + [MEMBERS[0]], MEMBERS[1:]])
def test_eligible_count_must_agree_with_a_unique_committed_roster(roster):
    with pytest.raises(QuorumEvidenceError, match="roster|eligible"):
        audit(roster=roster)


@pytest.mark.parametrize(
    "field,value",
    [
        ("eligible_count", 4),
        ("required_count", 2),
        ("threshold_percent", 0),
        ("threshold_percent", 101),
        ("threshold_percent", 80),
        ("stored_count", 2),
    ],
)
def test_snapshot_eligibility_threshold_and_count_must_support_events(field, value):
    chain = ContractSnapshots()
    setattr(chain, field, value)
    with pytest.raises(QuorumEvidenceError):
        audit(chain)


@pytest.mark.parametrize("field", ["eligible", "reported"])
@pytest.mark.parametrize("value", [False, 1, None])
def test_every_voter_needs_explicit_true_contract_eligibility_and_reported_flag(field, value):
    chain = ContractSnapshots()
    getattr(chain, field)[MEMBERS[2]] = value
    with pytest.raises(QuorumEvidenceError, match="contract snapshot"):
        audit(chain)


def test_event_threshold_cannot_change_between_votes():
    events = vote_events()
    events[1]["data"] = "0x" + ((2).to_bytes(32, "big") + (2).to_bytes(32, "big")).hex()
    with pytest.raises(QuorumEvidenceError, match="threshold changed"):
        audit(events=events)


@pytest.mark.parametrize("index", [3, 4])
def test_abort_and_selection_must_share_the_threshold_transaction(index):
    events = vote_events()
    events[index]["transactionHash"] = word(9999)
    with pytest.raises(QuorumEvidenceError, match="quorum transaction"):
        audit(events=events)


@pytest.mark.parametrize("index", [3, 4])
def test_transition_log_cannot_precede_the_threshold_vote(index):
    events = vote_events()
    events[index]["logIndex"] = "0x0"
    with pytest.raises(QuorumEvidenceError, match="before quorum"):
        audit(events=events)


@pytest.mark.parametrize("index", [3, 4])
def test_duplicate_abort_or_selection_events_are_not_atomic_proof(index):
    events = vote_events()
    events.append(copy.deepcopy(events[index]))
    with pytest.raises(QuorumEvidenceError, match="duplicate abort/reselection"):
        audit(events=events)


@pytest.mark.parametrize("replacement", [FAILED, "0x" + "ff" * 20])
def test_new_aggregator_must_be_a_different_roster_member(replacement):
    events = vote_events()
    events[3]["topics"][3] = word(replacement)
    events[4]["topics"][2] = word(replacement)
    with pytest.raises(QuorumEvidenceError, match="invalid replacement"):
        audit(events=events)


def test_abort_and_selection_must_name_the_same_replacement():
    events = vote_events()
    events[4]["topics"][2] = word(MEMBERS[3])
    with pytest.raises(QuorumEvidenceError, match="invalid replacement"):
        audit(events=events)


@pytest.mark.parametrize("target", [SELECTOR, GM])
def test_both_contracts_must_confirm_the_round_abort(target):
    chain = ContractSnapshots()
    chain.aborted[target] = False
    with pytest.raises(QuorumEvidenceError, match="confirm aborted round"):
        audit(chain)


def test_aborted_attempt_must_not_be_a_completed_training_round():
    chain = ContractSnapshots()
    chain.completed = True
    with pytest.raises(QuorumEvidenceError, match="counted as completed"):
        audit(chain)


@pytest.mark.parametrize(
    "field,value",
    [
        ("historical_aggregator", REPLACEMENT),
        ("historical_aborted", True),
        ("historical_completed", True),
    ],
)
def test_round_and_aggregator_must_remain_unchanged_below_quorum(field, value):
    chain = ContractSnapshots()
    setattr(chain, field, value)
    with pytest.raises(QuorumEvidenceError, match="below quorum"):
        audit(chain)


def test_unrelated_contract_removed_logs_and_other_rounds_cannot_supply_votes():
    for mutation in ({"address": GM}, {"removed": True}):
        events = vote_events()
        events[0].update(mutation)
        with pytest.raises(QuorumEvidenceError, match="incomplete"):
            audit(events=events)
    events = vote_events()
    events[0]["topics"][1] = word(2)
    with pytest.raises(QuorumEvidenceError, match="incomplete"):
        audit(events=events)


def test_unrelated_valid_logs_do_not_disturb_a_real_quorum():
    events = vote_events()
    unrelated = copy.deepcopy(events[0])
    unrelated["topics"][1] = word(9)
    removed = {**events[1], "removed": True}
    wrong_contract = {**events[1], "address": GM}
    assert audit(events=[unrelated, removed, wrong_contract, *events])["report_count"] == 3


def test_one_transaction_cannot_supply_multiple_distinct_timeout_votes():
    events = vote_events()
    events[1]["transactionHash"] = events[0]["transactionHash"]
    with pytest.raises(QuorumEvidenceError, match="one transaction"):
        audit(events=events)


@pytest.mark.parametrize("index", [3, 4])
def test_matching_transaction_hash_cannot_fake_an_atomic_transition_in_another_block(index):
    events = vote_events()
    events[index]["blockNumber"] = "0x13"
    if index == 3:
        events[4]["blockNumber"] = "0x13"
    with pytest.raises(QuorumEvidenceError, match="transaction|block"):
        audit(events=events)
