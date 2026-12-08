
import ipaddress
import copy


def is_internal(ip):
    """Return True if ip is a private (internal) address."""
    try:
        return ipaddress.ip_address(ip).is_private
    except (ValueError, TypeError):
        return False


def mask_group(group, mapping):
    """Return a copy of the group with internal IPs replaced by placeholders.
    `mapping` is a dict {real_ip: placeholder} shared across all groups,
    so the same IP always gets the same label.
    """

    # 1. Make a copy of the group
    masked = copy.deepcopy(group)

    # 2. Process IP addresses and indicators
    for field in ("src_ips", "dest_ips", "indicators"):
        for i, ip in enumerate(masked.get(field, [])):

            if is_internal(ip):
                if ip not in mapping:
                    n = len(mapping) + 1
                    mapping[ip] = f"<INTERNAL_HOST_{n}>"

                masked[field][i] = mapping[ip]

    # 3. Return the masked copy
    return masked


def unmask_text(text, mapping):
    """Replace placeholders in text with the real IPs (for showing results locally)."""

    for real_ip, placeholder in mapping.items():
        text = text.replace(placeholder, real_ip)

    return text


if __name__ == "__main__":
    from triagemate.parser import load_alerts
    from triagemate.grouping import group_alerts

    groups = group_alerts(load_alerts("data/output/eve.json"))
    mapping = {}

    for g in groups:
        m = mask_group(g, mapping)
        print(m["src_ips"], m["dest_ips"])

    print("Mapping (stays local):", mapping)

    test_map = {f"10.0.0.{n}": f"<INTERNAL_HOST_{n}>" for n in range(1, 12)}
    print(unmask_text("<INTERNAL_HOST_10> contacted <INTERNAL_HOST_1>", test_map))
