"""Remote port handling shared by IOS and IOS-XE LLDP parsers."""

import re

from muninn.os import OS
from muninn.patterns import INTERFACE_NAME_RE
from muninn.utils import canonical_interface_name


def normalize_remote_port(value: str) -> str:
    """Expand clear abbreviations without interpreting other vendors' port IDs."""
    if not INTERFACE_NAME_RE.fullmatch(value):
        return value
    prefix = re.split(r"\d", value, maxsplit=1)[0].lower()
    if len(prefix) < 2:
        return value
    expanded = canonical_interface_name(value, os=OS.CISCO_IOS)
    # The established mgmt -> Management contraction omits internal letters.
    if prefix == "mgmt" or expanded.lower().startswith(prefix):
        return expanded
    return value
