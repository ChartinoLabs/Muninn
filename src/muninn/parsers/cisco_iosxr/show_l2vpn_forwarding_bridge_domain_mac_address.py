"""Parse IOS-XR bridge-domain MAC forwarding entries by location."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_l2vpn_forwarding_bridge_domain_mac_address import (  # noqa: E501
        ShowL2vpnForwardingBridgeDomainMacAddressResultWithNulls,
    )

MacAddress = Annotated[str, SchemaDoc("MAC address as printed.")]


class ForwardingEntry(TypedDict):
    """Learned MAC forwarding information."""

    type: NotRequired[str]
    lc_learned: NotRequired[str]
    age_or_last_change: NotRequired[str]
    mapped_to: NotRequired[str]


ForwardingTable = dict[MacAddress, dict[InterfaceName, ForwardingEntry]]
_MISSING = {"n/a", "-", "none"}


def _entry(kind: str, lc: str, age: list[str], mapped: str) -> ForwardingEntry:
    entry: ForwardingEntry = {}
    if kind.lower() not in _MISSING:
        entry["type"] = kind
    if age[0].lower() not in _MISSING:
        entry["age_or_last_change"] = " ".join(age)
    if lc.lower() not in _MISSING:
        entry["lc_learned"] = lc
    if mapped.lower() not in _MISSING:
        entry["mapped_to"] = canonical_interface_name(mapped, os=OS.CISCO_IOSXR)
    return entry


@register(
    OS.CISCO_IOSXR,
    r"show l2vpn forwarding bridge-domain(?: (?P<bridge_domain>\S+))? "
    r"mac-address location (?P<location>\S+)",
    doc_template="show l2vpn forwarding bridge-domain [<bridge-domain>] "
    "mac-address location <location>",
)
class ShowL2vpnForwardingBridgeDomainMacAddressParser(
    BaseParser[
        ForwardingTable, "ShowL2vpnForwardingBridgeDomainMacAddressResultWithNulls"
    ]
):
    """Parse l2vpn forwarding bridge-domain mac-address output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ForwardingTable:
        """Extract l2vpn forwarding bridge-domain mac-address data."""
        rows: ForwardingTable = {}
        for raw in output.splitlines():
            line = raw.strip()
            if not re.match(r"^[\da-fA-F]{4}\.", line):
                continue
            mac, kind, port, lc, *age, mapped = line.split()
            if (
                not age
                or re.fullmatch(r"\d+[dhms]", lc)
                or (
                    len(age) > 1
                    and not re.fullmatch(
                        r"(?:\d+d )?(?:\d+h )?(?:\d+m )?\d+s", " ".join(age)
                    )
                )
            ):
                raise ValueError(line)
            if not MAC_ADDRESS_RE.fullmatch(mac) or port.lower() in _MISSING:
                raise ValueError(f"Invalid forwarding entry: {line}")
            interfaces = rows.setdefault(mac, {})
            interface = canonical_interface_name(port, os=cls.os)
            if interface in interfaces:
                raise ValueError(f"Repeated forwarding entry: {line}")
            interfaces[interface] = _entry(kind, lc, age, mapped)
        if not rows and "Learned from/Filtered on" not in output:
            raise ValueError("Missing MAC forwarding table")
        return rows
