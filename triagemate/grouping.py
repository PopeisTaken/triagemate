
import json
from triagemate.parser import load_alerts


def group_alerts(alerts):
    """Group flat alerts by signature_id and return a list of group summaries."""

    # 1. Build buckets
    buckets = {}

    for alert in alerts:
        signature_id = alert.get("signature_id")

        if signature_id not in buckets:
            buckets[signature_id] = []

        buckets[signature_id].append(alert)

    # 2. Build summary dictionaries
    summaries = []

    for signature_id, group in buckets.items():

        timestamps = [
            a.get("timestamp") for a in group
            if a.get("timestamp") is not None
        ]

        summary = {
            "signature_id": signature_id,
            "signature": group[0].get("signature"),
            "category": group[0].get("category"),
            "mitre_technique_id": group[0].get("mitre_technique_id"),
            "count": len(group),
            "severity": min(
                (a.get("severity") for a in group
                 if a.get("severity") is not None),
                default=None
            ),
            "first_seen": min(timestamps, default=None),
            "last_seen": max(timestamps, default=None),
            "src_ips": sorted(set(
                a.get("src_ip") for a in group if a.get("src_ip")
            )),
            "dest_ips": sorted(set(
                a.get("dest_ip") for a in group if a.get("dest_ip")
            )),
            "indicators": sorted(set(
                a.get("indicator") for a in group if a.get("indicator")
            ))
        }

        summaries.append(summary)

    # 3. Sort by severity (1 = most severe)
    summaries.sort(
        key=lambda x: (
            x["severity"] is None,
            x["severity"] if x["severity"] is not None else float("inf")
        )
    )

    return summaries


if __name__ == "__main__":
    alerts = load_alerts("data/output/eve.json")
    groups = group_alerts(alerts)

    print(f"{len(alerts)} alerts -> {len(groups)} groups")

    for g in groups:
        print(g["count"], g["severity"], g["signature"])
def __main__():
    print(json.dumps(groups[0], indent=2))