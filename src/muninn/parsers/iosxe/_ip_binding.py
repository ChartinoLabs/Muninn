"""Table patterns for IP source and DHCP snooping bindings."""

import re

ENTRY_PATTERN = re.compile(
    r"^(?P<mac>\S+)\s+(?P<ip>\S+)\s+(?P<lease>\d+|infinite)\s+(?P<type>\S+)\s+"
    r"(?P<vlan>\d+)\s+(?P<interface>\S+)$"
)
TOTAL_PATTERN = re.compile(r"^Total\s+number\s+of\s+bindings:\s+(?P<count>\d+)$", re.I)
