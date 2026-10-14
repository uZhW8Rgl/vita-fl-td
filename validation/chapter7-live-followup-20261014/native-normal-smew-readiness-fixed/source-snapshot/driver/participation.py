"""Attribute actual completed-round work to each committed participant."""

from eth_abi import decode

from .quorum import need, position, topic, word_address


def audit_participation(chain, identity, events, *, completed_rounds, roster, block, expected_inactive=()):
    members = [member.lower() for member in roster]
    need(len(set(members)) == len(members), "duplicate participation roster")
    inactive = {account.lower() for account in expected_inactive}
    need(inactive <= set(members), "inactive exemption is outside the committed roster")
    signature = topic("RoundAggregationInputExtended(uint256,address,uint32,bytes32,bytes32)")
    logs = [
        event
        for event in events
        if str(event.get("address", "")).lower() == identity["aggregation_policy"].lower()
        and not event.get("removed")
        and event.get("topics", [None])[0] == signature
    ]
    workers = {
        account: {"account": account, "contributed_rounds": [], "aggregated_rounds": []}
        for account in members
    }
    rounds = []
    for number in completed_rounds:
        if number == 0:
            continue
        evidence = chain.evidence(number, block)
        aggregator = evidence["aggregator"].lower()
        need(aggregator in workers and evidence["published"] is True, "invalid publication participant")
        selected = sorted([event for event in logs if int(event["topics"][1], 16) == number], key=position)
        need(
            len(selected) == evidence["input_count"] and len(selected) > 0,
            "contribution events differ from published input count",
        )
        contributors = []
        for count, event in enumerate(selected, 1):
            need(len(event["topics"]) == 3, "invalid contribution topics")
            account = word_address(event["topics"][2])
            need(
                account in workers and account != aggregator and account not in contributors,
                "invalid or duplicate contribution participant",
            )
            accepted, commitment, root = decode(
                ["uint32", "bytes32", "bytes32"], bytes.fromhex(event["data"][2:])
            )
            need(
                accepted == count and commitment != bytes(32),
                "invalid contribution event commitment or count",
            )
            contributors.append(account)
            workers[account]["contributed_rounds"].append(number)
        need(
            "0x" + root.hex() == evidence["input_root"].lower(),
            "last contribution root differs from publication",
        )
        workers[aggregator]["aggregated_rounds"].append(number)
        rounds.append(
            {
                "round": number,
                "aggregator": aggregator,
                "contributors": contributors,
                "input_count": len(contributors),
                "transaction_hashes": [event["transactionHash"] for event in selected],
            }
        )
    need(
        all(
            account in inactive or worker["contributed_rounds"] or worker["aggregated_rounds"]
            for account, worker in workers.items()
        ),
        "not every committed worker contributed or aggregated a completed training round",
    )
    return {
        "block": block,
        "workers": list(workers.values()),
        "rounds": rounds,
        "all_workers_active": all(
            worker["contributed_rounds"] or worker["aggregated_rounds"] for worker in workers.values()
        ),
        "expected_inactive": sorted(inactive),
        "all_required_workers_active": True,
        "bootstrap_included": False,
    }
