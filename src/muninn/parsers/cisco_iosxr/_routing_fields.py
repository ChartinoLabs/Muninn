"""Read labelled IOS-XR routing fields."""

import re
from typing import cast


def read_fields(
    target: object, line: str, patterns: dict[str, str], numeric: set[str]
) -> bool:
    """Return whether the label is known, writing only recognized values."""
    for label, pattern in patterns.items():
        if not line.startswith(label):
            continue
        value = line[len(label) :].strip()
        match = re.fullmatch(pattern, value)
        if not match:
            return True
        fields = cast(dict[str, object], target)
        for key, item in match.groupdict().items():
            if item and item.lower() not in {"none", "n/a", "-"}:
                fields[key] = int(item) if key in numeric else item
        return True
    return False
