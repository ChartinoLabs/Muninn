"""Address tokens shared by IOS-XR MPLS and traffic engineering parsers."""

from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX

# Require compression or a full address so timestamps cannot start peer rows.
IPV6_ADDRESS = (
    r"(?:[\da-fA-F:]{0,37}::[\da-fA-F:.]{0,43}|"
    r"(?:[\da-fA-F]{1,4}:){6}"
    rf"(?:[\da-fA-F]{{1,4}}:[\da-fA-F]{{1,4}}|{IPV4_ADDRESS}))"
    r"(?:%[\w./-]+)?"
)
IP_ADDRESS = rf"(?:{IPV4_ADDRESS}|{IPV6_ADDRESS})"
IP_PREFIX = rf"(?:{IPV4_PREFIX}|{IPV6_ADDRESS}/\d{{1,3}})"


def binding_sid(value: str) -> int | str:
    """Keep numeric MPLS labels as integers and other SID values as printed."""
    return int(value) if value.isdecimal() else value
