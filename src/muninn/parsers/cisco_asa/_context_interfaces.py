"""Interface lists in ASA security context reports."""

import re

from muninn.os import OS
from muninn.utils import canonical_interface_name


def context_interfaces(names: str) -> list[str]:
    """Expand comma-separated names, including an explicitly empty list."""
    if not names:
        return []
    if not re.fullmatch(r"[^,\s]+(?:,\s*[^,\s]+)*", names):
        raise ValueError(f"Invalid context interfaces: {names}")
    return [
        canonical_interface_name(name.strip(), os=OS.CISCO_ASA)
        for name in names.split(",")
    ]
