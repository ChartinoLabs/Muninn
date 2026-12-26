"""Parse IOS-XE uplink probe counters and interface scores."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName
from muninn.tags import ParserTag

from ._cli import NUMBER, PLACEHOLDER
from ._fields import CELL, add, blocks, is_placeholder
from ._uac import UplinkStatus, interface, table_match, uplink_fields, uplink_status

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_uac_uplink_db import ShowUacUplinkDbResultWithNulls


class ProbeCounts(TypedDict):
    """Selected or preferred uplink and its pass counts."""

    interface: NotRequired[str]
    ping_pass_count: NotRequired[int]
    gw_arp_pass_count: NotRequired[int]


class Candidate(TypedDict):
    """Uplink candidate, probe values, and scoring columns."""

    score: NotRequired[int]
    state: NotRequired[int | str]
    ip_address: NotRequired[str]
    subnet: NotRequired[str]
    ipv6_address: NotRequired[str]
    prefix: NotRequired[int]
    arp_fail: NotRequired[int]
    ping_fail: NotRequired[int]
    gw_probe: NotRequired[str]
    ping: NotRequired[str]
    rescore: NotRequired[int]
    allowed: NotRequired[int]


class Family(TypedDict):
    """Uplink summaries and candidate interfaces for one address family."""

    uplink: NotRequired[ProbeCounts]
    preferred_uplink: NotRequired[ProbeCounts]
    interfaces: NotRequired[dict[InterfaceName, Candidate]]


class ShowUacUplinkDbResult(UplinkStatus):
    """Uplink database by address family."""

    address_families: dict[AddressFamily, Family]


_SECTION = (
    r"(?i:IPv([46]))( Preferred)? Uplink:\s+(.+)"
    r"|IfName\s+Score\s+State\s+(IPAddress\s+Subnet/Prefix|IPv6Address\s+Prefix)"
    r"\s+ARPFail\s+PingFail\s+GWProbe\s+Ping\s+ReScore(\s+Allowed)?"
)
_COUNTS = {
    "Ping Pass Count": "ping_pass_count",
    "GW ARP Pass Count": "gw_arp_pass_count",
}
_PROBE = rf"(?:[0-9A-Fa-f]+|{PLACEHOLDER})"


def _candidate_pattern(*, ipv4: bool, allowed: bool) -> re.Pattern[str]:
    address = (
        rf"(?P<ip_address>{IPV4_ADDRESS}|{PLACEHOLDER})\s+"
        rf"(?P<subnet>{IPV4_ADDRESS}|{PLACEHOLDER})"
        if ipv4
        else rf"(?P<ipv6_address>[0-9a-fA-F]*:[0-9a-fA-F:]+|{PLACEHOLDER})"
        rf"\s+(?P<prefix>{NUMBER})"
    )
    return re.compile(
        rf"({INTERFACE_NAME})\s+(?P<score>{NUMBER})\s+(?P<state>{CELL})\s+{address}"
        rf"\s+(?P<arp_fail>{NUMBER})\s+(?P<ping_fail>{NUMBER})"
        rf"\s+(?P<gw_probe>{_PROBE})\s+(?P<ping>{_PROBE})\s+(?P<rescore>{NUMBER})"
        + (rf"\s+(?P<allowed>{NUMBER})" if allowed else "")
    )


def _candidates(lines: list[str], *, ipv4: bool, allowed: bool) -> dict[str, Candidate]:
    pattern = _candidate_pattern(ipv4=ipv4, allowed=allowed)
    # Score through ReScore are right-aligned except for the IP address and subnet.
    starts = [0, 12, 18, 26, 47 if ipv4 else 55, 61, 70, 80, 91, 102]
    if allowed:
        starts.append(110)
    entries: dict[str, Candidate] = {}
    for line in lines:
        row = table_match(pattern, line, starts)
        data: dict[str, int | str] = {}
        for name, value in row.groupdict().items():
            if is_placeholder(value):
                continue
            # Probe handles are hexadecimal even when they contain only digits.
            if name not in {"gw_probe", "ping"} and value.isdecimal():
                data[name] = int(value)
            else:
                data[name] = value
        add(entries, interface(row[1], line), cast(Candidate, data), line)
    return entries


def _summary(family: Family, header: re.Match[str], lines: list[str]) -> None:
    key = "preferred_uplink" if header[2] else "uplink"
    if key in family:
        raise ValueError(f"Duplicate uplink: {header[0]}")
    counts = uplink_fields(lines, _COUNTS, set(_COUNTS.values()))
    summary = cast(ProbeCounts, counts)
    if not is_placeholder(header[3]):
        summary["interface"] = interface(header[3], header[0])
    family[key] = summary


@register(OS.CISCO_IOSXE, "show uac uplink db")
class ShowUacUplinkDbParser(
    BaseParser[ShowUacUplinkDbResult, "ShowUacUplinkDbResultWithNulls"]
):
    """Parse uplink probe counters and interface scores."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowUacUplinkDbResult:
        """Join summaries to tables by address family, including empty tables."""
        status, lines = uplink_status(output)
        families: dict[str, Family] = {}
        for header, rows in blocks(lines, _SECTION):
            if header[1]:
                family = families.setdefault("IPv" + header[1], Family())
                _summary(family, header, rows)
            else:
                ipv4 = header[4].startswith("IPAddress")
                family = families.setdefault("IPv4" if ipv4 else "IPv6", Family())
                if "interfaces" in family:
                    raise ValueError(f"Duplicate interface table: {header[0]}")
                family["interfaces"] = _candidates(
                    rows, ipv4=ipv4, allowed=bool(header[5])
                )
        if not families:
            raise ValueError("Missing uplink database")
        return ShowUacUplinkDbResult(**status, address_families=families)
