"""Read the IS-IS overload bit that IOS-XR prints for each level."""

import re
from typing import NotRequired, TypedDict


class OverloadBit(TypedDict):
    """Overload bit of one level and the lines printed below it."""

    status: str
    suppressed_prefixes: NotRequired[list[str]]
    condition: NotRequired[str]
    set_since: NotRequired[str]


def overload_detail(entry: OverloadBit, line: str) -> bool:
    """Store a line that describes the overload bit above it."""
    if re.fullmatch(r"\S+ prefixes suppressed(?:, \S+ prefixes suppressed)*", line):
        entry["suppressed_prefixes"] = re.findall(r"(\S+) prefixes", line)
    elif since := re.fullmatch(r"set since (.+)", line):
        entry["set_since"] = since[1]
    elif re.fullmatch(r"(?:always )?set\b[^:]*", line):
        entry["condition"] = line
    else:
        return False
    return True
