"""A registered worker is active only through completed-round contribution evidence."""

import copy

import pytest
from eth_utils import keccak

from vita_fl_td.participation import audit_participation
from vita_fl_td.quorum import QuorumEvidenceError

MEMBERS = [f"0x{number:040x}" for number in range(1, 7)]
POLICY = "0x" + "ab" * 20
IDENTITY = {"aggregation_policy": POLICY}
SIGNATURE = "0x" + keccak(text="RoundAggregationInputExtended(uint256,address,uint32,bytes32,bytes32)").hex()


def word(value):
    return (int(value, 16) if isinstance(value, str) else value).to_bytes(32, "big").hex()


def aggregator(number):
    return MEMBERS[(number - 1) % len(MEMBERS)]


def root(number):
    return "0x" + word(number + 10000)


def contribution_events(number, contributors=None):
    if contributors is None:
        contributors = [member for member in MEMBERS if member != aggregator(number)]
    return [
        {
            "address": POLICY,
            "blockNumber": hex(50 + number),
            "transactionIndex": hex(count - 1),
            "logIndex": hex(count - 1),
            "transactionHash": "0x" + word(number * 100 + count),
            "topics": [SIGNATURE, "0x" + word(number), "0x" + word(account)],
            "data": "0x"
            + word(count)
            + word(1000 + count)
            + (root(number)[2:] if count == len(contributors) else word(number * 1000 + count)),
        }
        for count, account in enumerate(contributors, 1)
    ]


class Publications:
    def __init__(self, numbers):
        self.reads = []
        self.records = {
            number: {
                "aggregator": aggregator(number),
                "published": True,
                "input_count": 5,
                "input_root": root(number),
            }
            for number in numbers
        }

    def evidence(self, number, block):
        assert block == "0x99"
        self.reads.append(number)
        return copy.deepcopy(self.records[number])


def audit(chain, events, numbers=(0, 1), roster=MEMBERS):
    return audit_participation(chain, IDENTITY, events, completed_rounds=numbers, roster=roster, block="0x99")


def test_all_six_workers_are_attributed_from_five_real_training_rounds():
    chain = Publications(range(1, 6))
    events = [event for number in range(1, 6) for event in contribution_events(number)]
    result = audit(chain, list(reversed(events)), numbers=range(6))
    assert result["all_workers_active"] is True
    assert result["bootstrap_included"] is False
    assert len(result["workers"]) == 6
    assert chain.reads == [1, 2, 3, 4, 5]
    assert [row["round"] for row in result["rounds"]] == [1, 2, 3, 4, 5]
    assert sum(len(worker["contributed_rounds"]) for worker in result["workers"]) == 25
    assert sum(len(worker["aggregated_rounds"]) for worker in result["workers"]) == 5
    assert all(
        len(worker["contributed_rounds"]) + len(worker["aggregated_rounds"]) == 5
        for worker in result["workers"]
    )
    assert result["rounds"][0]["transaction_hashes"] == ["0x" + word(100 + count) for count in range(1, 6)]


def test_publishing_aggregator_is_active_without_a_client_contribution():
    result = audit(Publications([1]), contribution_events(1))
    worker = next(row for row in result["workers"] if row["account"] == aggregator(1))
    assert worker["contributed_rounds"] == []
    assert worker["aggregated_rounds"] == [1]


def test_roster_registration_without_actual_completed_work_is_insufficient():
    chain = Publications([1])
    chain.records[1]["input_count"] = 4
    events = contribution_events(1, MEMBERS[1:5])
    with pytest.raises(QuorumEvidenceError, match="not every committed worker"):
        audit(chain, events)


def test_work_in_aborted_or_unselected_round_does_not_count_as_completed_activity():
    chain = Publications([1])
    chain.records[1]["input_count"] = 4
    events = contribution_events(1, MEMBERS[1:5]) + contribution_events(2)
    with pytest.raises(QuorumEvidenceError, match="not every committed worker"):
        audit(chain, events, numbers=(0, 1))
    assert chain.reads == [1]


def test_bootstrap_events_never_substitute_for_training_participation():
    chain = Publications([])
    with pytest.raises(QuorumEvidenceError, match="not every committed worker"):
        audit(chain, contribution_events(0), numbers=(0,))
    assert chain.reads == []


def test_only_explicit_failed_member_is_exempt_from_completed_participation():
    chain = Publications([1])
    chain.records[1]["input_count"] = 4
    events = contribution_events(1, MEMBERS[1:5])
    result = audit_participation(
        chain,
        IDENTITY,
        events,
        completed_rounds=[1],
        roster=MEMBERS,
        block="0x99",
        expected_inactive=[MEMBERS[5]],
    )
    assert result["all_workers_active"] is False
    assert result["all_required_workers_active"] is True
    assert result["expected_inactive"] == [MEMBERS[5]]
    with pytest.raises(QuorumEvidenceError, match="not every committed worker"):
        audit_participation(
            chain,
            IDENTITY,
            events,
            completed_rounds=[1],
            roster=MEMBERS,
            block="0x99",
            expected_inactive=[MEMBERS[4]],
        )
    with pytest.raises(QuorumEvidenceError, match="outside the committed roster"):
        audit_participation(
            chain,
            IDENTITY,
            events,
            completed_rounds=[1],
            roster=MEMBERS,
            block="0x99",
            expected_inactive=["0x" + "ff" * 20],
        )


@pytest.mark.parametrize("account", [MEMBERS[0], MEMBERS[1], "0x" + "ff" * 20])
def test_aggregator_duplicate_or_foreign_client_contribution_is_rejected(account):
    events = contribution_events(1)
    events[1]["topics"][2] = "0x" + word(account)
    with pytest.raises(QuorumEvidenceError, match="invalid or duplicate contribution"):
        audit(Publications([1]), events)


@pytest.mark.parametrize("mutation", [{"address": "0x" + "ff" * 20}, {"removed": True}])
def test_wrong_contract_or_removed_event_cannot_supply_a_missing_contribution(mutation):
    events = contribution_events(1)
    events[-1].update(mutation)
    with pytest.raises(QuorumEvidenceError, match="published input count"):
        audit(Publications([1]), events)


def test_last_input_root_must_match_the_published_model_evidence():
    chain = Publications([1])
    chain.records[1]["input_root"] = "0x" + "ee" * 32
    with pytest.raises(QuorumEvidenceError, match="root differs from publication"):
        audit(chain, contribution_events(1))


@pytest.mark.parametrize("field", ["count", "commitment"])
def test_input_extension_requires_consecutive_count_and_nonzero_commitment(field):
    events = contribution_events(1)
    data = events[2]["data"][2:]
    events[2]["data"] = "0x" + (word(2) + data[64:] if field == "count" else data[:64] + word(0) + data[128:])
    with pytest.raises(QuorumEvidenceError, match="commitment or count"):
        audit(Publications([1]), events)


@pytest.mark.parametrize("field,value", [("published", False), ("aggregator", "0x" + "ff" * 20)])
def test_activity_requires_a_real_publication_by_a_committed_aggregator(field, value):
    chain = Publications([1])
    chain.records[1][field] = value
    with pytest.raises(QuorumEvidenceError, match="invalid publication participant"):
        audit(chain, contribution_events(1))


def test_duplicate_committed_roster_cannot_inflate_active_worker_count():
    with pytest.raises(QuorumEvidenceError, match="duplicate participation roster"):
        audit(Publications([1]), contribution_events(1), roster=MEMBERS + [MEMBERS[0]])
