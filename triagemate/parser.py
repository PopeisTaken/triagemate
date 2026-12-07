
import json


def get_indicator(event):
    """Return the most useful indicator (domain) for an event, or None.
    DNS  -> event["dns"]["queries"][0]["rrname"]
    HTTP -> event["http"]["hostname"]
    TLS  -> event["tls"]["sni"]
    """
    app_proto = event.get("app_proto")

    if app_proto == "dns":
        queries = event.get("dns", {}).get("queries", [])
        if queries:
            return queries[0].get("rrname")

    elif app_proto == "http":
        return event.get("http", {}).get("hostname")

    elif app_proto == "tls":
        return event.get("tls", {}).get("sni")

    return None


def get_mitre_technique(alert):
    """Return the first MITRE technique ID (e.g. 'T1189') or None."""
    techniques = alert.get("metadata", {}).get(
        "mitre_technique_id", []
    )

    if techniques:
        return techniques[0]

    return None


def load_alerts(path):
    """Read a Suricata eve.json (JSON Lines) and return a list of flat alert dicts."""
    alerts = []
    skipped = 0
    with open(path, "r", encoding="utf-8") as file:
        for line in file:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                skipped += 1 
                continue

            if skipped:
                print(f"Warning: skipped {skipped} malformed lines in {path}")


            # Only process alert events
            if event.get("event_type") != "alert":
                continue

            alert = event.get("alert", {})

            flat_alert = {
                "timestamp": event.get("timestamp"),
                "src_ip": event.get("src_ip"),
                "src_port": event.get("src_port"),
                "dest_ip": event.get("dest_ip"),
                "dest_port": event.get("dest_port"),
                "proto": event.get("proto"),
                "app_proto": event.get("app_proto"),
                "signature": alert.get("signature"),
                "signature_id": alert.get("signature_id"),
                "category": alert.get("category"),
                "severity": alert.get("severity"),
                "indicator": get_indicator(event),
                "mitre_technique_id": get_mitre_technique(alert)
            }

            alerts.append(flat_alert)

    return alerts


if __name__ == "__main__":
    alerts = load_alerts("data/output/eve.json")
    print(f"Loaded {len(alerts)} alerts")

    for a in alerts[:3]:
        print(a)

        buckets = {}
        for alert in alerts:
            key = (alert["signature_id"], alert["indicator"])
            if key not in buckets:
                buckets[key] = []
                buckets[key].append(alert)
