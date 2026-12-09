
import json
import re

ATTACK_PATH = "data/reference/enterprise-attack.json"
ID_PATTERN = re.compile(r"^T\d{4}(\.\d{3})?$")


def load_techniques(path=ATTACK_PATH):
    """Return a dict {technique_id: {"name": ..., "retired": bool}}."""
    techniques = {}

    # 1. Load the JSON file
    with open(path, "r", encoding="utf-8") as file:
        data = json.load(file)

    # 2. Loop through objects and keep attack-pattern entries
    for obj in data["objects"]:
        if obj.get("type") != "attack-pattern":
            continue

        # 3. Find the MITRE ATT&CK external reference
        external_id = None

        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                external_id = ref.get("external_id")
                break

        # Skip objects without a MITRE ATT&CK ID
        if not external_id:
            continue

        # 4. Check whether the technique is retired/deprecated
        retired = (
            obj.get("revoked", False)
            or obj.get("x_mitre_deprecated", False)
        )

        # 5. Store technique details
        techniques[external_id] = {
            "name": obj["name"],
            "retired": retired
        }

    return techniques


def check_technique(tid, techniques):
    """Return a list of error strings (empty = OK). None is allowed."""

    # 1. None is allowed
    if tid is None:
        return []

    # 2. Check format
    if not isinstance(tid, str) or not ID_PATTERN.match(tid):
        return [f"bad format: {tid}"]

    # 3. Check whether technique exists
    if tid not in techniques:
        return [f"unknown technique: {tid}"]

    # 4. Check whether technique is retired
    if techniques[tid]["retired"]:
        return [f"retired technique: {tid}"]

    # 5. Valid technique
    return []


if __name__ == "__main__":
    techniques = load_techniques()
    print(f"Loaded {len(techniques)} techniques")
    print("T1189 =", techniques.get("T1189"))

    # The model got the right answer, so test the guardrail with deliberately bad input
    tests = ["T1189", None, "T9999", "T1189.999", "Drive-by", "t1189", 1189]

    for t in tests:
        print(repr(t), "->", check_technique(t, techniques) or "OK")
