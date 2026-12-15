"""Configured AAA authorization and accounting lists."""

import re
from collections import Counter
from typing import NotRequired, TypedDict


class ConfiguredList(TypedDict):
    """A configured method chain in evaluation order."""

    valid: bool
    state: str
    method_chain: str
    action: NotRequired[str]


_ENTRY = re.compile(
    r"name=\s*(.+?)\s+valid=(\S+)\s+id=[\da-fA-F]+\s+"
    r"(?:Action=(.+?)\s+)?:state=(\S+)\s*:\s*(.*)"
)


def configured_lists(output: str, prefix: str) -> dict[str, dict[str, ConfiguredList]]:
    """Scope names by queue, distinguishing repeated command privilege sections."""
    sections: Counter[str] = Counter()
    result: dict[str, dict[str, ConfiguredList]] = {}
    queue = ""
    for raw in output.splitlines():
        line = raw.strip()
        if line == "permanent lists":
            break
        if line.startswith(f"{prefix} queue="):
            name = line.split("=", 1)[1]
            sections[name] += 1
            queue = name if sections[name] == 1 else f"{name}:{sections[name]}"
        elif queue and (match := _ENTRY.fullmatch(line)):
            label, valid, action, state, methods = match.groups()
            entry: ConfiguredList = {
                "valid": valid == "TRUE",
                "state": state,
                "method_chain": " ".join(methods.split()),
            }
            if action:
                entry["action"] = action
            result.setdefault(queue, {})[label] = entry
    return result
