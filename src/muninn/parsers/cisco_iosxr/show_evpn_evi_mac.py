"""Parser for 'show evpn evi mac' command on Cisco IOS-XR.

IOS-XR ``show evpn evi mac`` displays the EVPN MAC address table across all
EVI instances.  Depending on terminal width, each entry may appear as a single
line (wide terminal) or span two lines (narrow terminal).  In the two-line
format the first line contains VPN-ID, encapsulation type, MAC address, and IP
address; the second contains the nexthop and MPLS label (or SID).

The parser produces a nested dict keyed first by EVI (VPN-ID as string), then
by MAC address and IP address as printed.
"""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.schema import Evi
from muninn.tags import ParserTag

from .show_evpn_evi_mac_detail import BindingAddress, MacAddress, add_mac

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_evpn_evi_mac import ShowEvpnEviMacResultWithNulls

__all__ = ["ShowEvpnEviMacParser"]


class EvpnMacEntry(TypedDict):
    """Schema for a single EVPN MAC entry within an EVI."""

    encapsulation: NotRequired[str]
    nexthop: str
    label: int
    sid: NotRequired[str]


#: Per-EVI dict keyed by MAC address.
EviMacTable = dict[MacAddress, dict[BindingAddress, EvpnMacEntry]]

#: Top-level result keyed by EVI (VPN-ID as string).
ShowEvpnEviMacResult = dict[Evi, EviMacTable]


# Single-line format (wide terminal):
# VPN-ID, Encap, MAC, IP, Nexthop, Label, optional SID
_SINGLE_LINE_PATTERN = re.compile(
    r"^(?P<vpn_id>\d+)\s+"
    r"(?P<encapsulation>\S+)\s+"
    rf"(?P<mac_address>{MAC_ADDRESS})\s+"
    r"(?P<ip_address>\S+)\s+"
    r"(?P<nexthop>\S+)\s+"
    r"(?P<label>\d+)"
    r"(?:\s+(?P<sid>\S+))?\s*$"
)

# Two-line format (narrow terminal) — first line: VPN-ID, Encap, MAC, IP address
_ENTRY_LINE1_PATTERN = re.compile(
    r"^(?P<vpn_id>\d+)\s+"
    r"(?P<encapsulation>\S+)\s+"
    rf"(?P<mac_address>{MAC_ADDRESS})\s+"
    r"(?P<ip_address>\S+)\s*$"
)

# Two-line format — second line: Nexthop, Label, optional SID
_ENTRY_LINE2_PATTERN = re.compile(
    r"^(?P<nexthop>\S+)\s+(?P<label>\d+)(?:\s+(?P<sid>\S+))?\s*$"
)


def _build_entry(
    encap: str,
    nexthop: str,
    label: str,
    sid: str | None,
) -> EvpnMacEntry:
    """Construct an EvpnMacEntry from parsed field values."""
    entry: EvpnMacEntry = {
        "nexthop": nexthop,
        "label": int(label),
    }
    if encap.upper() not in ("N/A", "NA"):
        entry["encapsulation"] = encap
    if sid:
        entry["sid"] = sid
    return entry


@register(
    OS.CISCO_IOSXR,
    r"show evpn evi vpn-id (?P<vpn_id>\d+) mac",
    doc_template="show evpn evi vpn-id <vpn-id> mac",
)
@register(OS.CISCO_IOSXR, "show evpn evi mac")
class ShowEvpnEviMacParser(
    BaseParser[ShowEvpnEviMacResult, "ShowEvpnEviMacResultWithNulls"]
):
    """Parser for 'show evpn evi mac' on Cisco IOS-XR.

    Parses the EVPN MAC address table showing EVI, encapsulation type, MAC
    address, IP address, nexthop, and MPLS label for each entry.  Supports
    both single-line format (wide terminal) and two-line wrapped format
    (narrow terminal).

    Result shape: ``{evi_id: {mac_address: {ip_address: entry_details}}}``.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowEvpnEviMacResult:
        """Parse 'show evpn evi mac' output on Cisco IOS-XR.

        Handles both single-line format (wide terminal) and two-line wrapped
        format (narrow terminal).

        Args:
            output: Raw CLI output from the command.

        Returns:
            Nested dict keyed by EVI, MAC address and IP address.

        Raises:
            ValueError: If no MAC entries are found in the output.
        """
        result: ShowEvpnEviMacResult = {}
        lines = output.splitlines()

        i = 0
        while i < len(lines):
            line = lines[i].strip()

            first = last = _SINGLE_LINE_PATTERN.match(line)
            if first is None and i + 1 < len(lines):
                first = _ENTRY_LINE1_PATTERN.match(line)
                if first:
                    last = _ENTRY_LINE2_PATTERN.match(lines[i + 1].strip())
                    if last:
                        i += 1
            i += 1
            if first is None or last is None:
                continue

            entry = _build_entry(
                encap=first.group("encapsulation"),
                nexthop=last.group("nexthop"),
                label=last.group("label"),
                sid=last.group("sid"),
            )
            add_mac(
                result,
                first["vpn_id"],
                first["mac_address"],
                first["ip_address"],
                entry,
            )

        if not result:
            msg = "No EVPN MAC entries found in output"
            raise ValueError(msg)

        return result
