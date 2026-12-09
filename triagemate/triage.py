
import json
import os

from anthropic import Anthropic
from dotenv import load_dotenv

from triagemate.prompts import SYSTEM_PROMPT
from triagemate.attack import load_techniques, check_technique

load_dotenv()                                  # reads .env into the environment
MODEL = os.getenv("TRIAGEMATE_MODEL", "claude-haiku-5-5")
client = Anthropic()                           # picks up ANTHROPIC_API_KEY automatically
TECHNIQUES = load_techniques()                 # loaded from attack.json on first use
ALLOWED = {
    "verdict": {"malicious", "suspicious", "benign"},
    "severity": {"Low", "Medium", "High", "Critical"},
    "confidence": {"low", "medium", "high"},
}


def build_prompt(masked_group):
    """Turn a MASKED group into the user message.
    Exclude mitre_technique_id (ground truth, D14).
    Wrap the data in <alert_data> tags.
    """
    # 1. Copy group without the MITRE ground truth
    clean_group = {
        k: v for k, v in masked_group.items()
        if k != "mitre_technique_id"
    }

    # 2. Convert dictionary to formatted JSON text
    json_text = json.dumps(clean_group, indent=2)

    # 3. Wrap in alert_data tags
    return f"<alert_data>\n{json_text}\n</alert_data>"


def call_llm(prompt):
    """Send the prompt to Claude and return the raw text reply."""
    response = client.messages.create(
        model=MODEL,
        max_tokens=4000,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": prompt}],
    )

    print(f"[tokens] in: {response.usage.input_tokens}, "
          f"out: {response.usage.output_tokens}, "
          f"stop: {response.stop_reason}")

    if response.stop_reason == "max_tokens":
        print("Warning: model: reply was cut off(hit max_tokens)")

    return "".join(
        block.text for block in response.content if block.type == "text"
    )


def check_technique(technique_id, techniques):
    """Check the returned technique ID against the loaded technique catalog."""
    if techniques is None:
        return []
    if technique_id not in techniques:
        return [f"invalid mitre_technique_id: {technique_id}"]
    return []


def parse_and_validate(raw_text):
    """Parse the model's reply and check it follows the rules.
    Return (result_dict, errors_list). Empty errors = valid.
    """

    # 1. Attempt to parse JSON
    try:
        result = json.loads(raw_text)
    except json.JSONDecodeError:
        return None, ["not valid JSON"]

    errors = []

    # Check that the response is a dictionary
    if not isinstance(result, dict):
        return None, ["response must be a JSON object"]

    # 2. Check every expected key exists
    expected_keys = (
        "verdict",
        "severity",
        "confidence",
        "mitre_technique_id",
        "reasoning",
        "next_steps"
    )

    for key in expected_keys:
        if key not in result:
            errors.append(f"missing key: {key}")

    # 3. Check verdict, severity and confidence values
    for key, allowed_values in ALLOWED.items():
        if key in result:
            if result[key] not in allowed_values:
                errors.append(
                    f"invalid {key}: {result[key]}"
                )

    # 4. Check next_steps is a list
    if "next_steps" in result:
        if not isinstance(result["next_steps"], list):
            errors.append("next_steps must be a list")

    errors.extend(check_technique(result.get("mitre_technique_id"), TECHNIQUES))
    # 5. Return result and validation errors
    return result, errors



if __name__ == "__main__":
    from triagemate.parser import load_alerts
    from triagemate.grouping import group_alerts
    from triagemate.masking import mask_group

    groups = group_alerts(load_alerts("data/output/eve.json"))
    mapping = {}
    top = mask_group(groups[0], mapping)

    prompt = build_prompt(top)
    print("=== PROMPT SENT ===\n", prompt)

    raw = call_llm(prompt)
    print("=== RAW REPLY ===\n", raw)

    result, errors = parse_and_validate(raw)
    print("=== ERRORS ===", errors or "none")
    print("=== GROUND TRUTH MITRE ===", groups[0]["mitre_technique_id"])
