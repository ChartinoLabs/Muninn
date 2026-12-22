"""Parse IOS-XE show ip verify source output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_verify_source import (
        ShowIpVerifySourceResultWithNulls,
    )

SourceFilterKey = Annotated[
    str, SchemaDoc("Source IPv4 address or filter action, such as `deny-all`.")
]


class SourceBinding(TypedDict):
    """MAC address or filter action reported for a source."""

    mac_address: NotRequired[str]


class SourceFilter(TypedDict):
    """Interface filter with MAC addresses by VLAN and IP."""

    filter_type: str
    filter_mode: str
    vlans: NotRequired[dict[VlanId, dict[SourceFilterKey, SourceBinding]]]


ShowIpVerifySourceResult = dict[InterfaceName, SourceFilter]

_ROW = re.compile(
    rf"({INTERFACE_NAME})\s+((?>ip trk\b|\S+))\s+(\S+)"
    rf"(?:\s+({IPV4_ADDRESS}|[A-Za-z][\w-]*)"
    rf"(?:\s+({MAC_ADDRESS_COLON}|[A-Za-z][\w-]*))?\s+(\d+(?:,\d+)*))?"
)


def _store(result: ShowIpVerifySourceResult, match: re.Match[str]) -> None:
    name, kind, mode, ip, mac, vlans = match.groups()
    interface = canonical_interface_name(name, os=OS.CISCO_IOSXE)
    entry = result.setdefault(interface, {"filter_type": kind, "filter_mode": mode})
    if (entry["filter_type"], entry["filter_mode"]) != (kind, mode):
        raise ValueError(f"Conflicting filters for {interface}")
    if not ip and mode != "active" and "." not in mode:
        return
    if not ip or (kind == "ip-mac" and not mac) or (kind in {"ip", "ip trk"} and mac):
        raise ValueError(f"Incomplete source filter: {match[0]}")
    if mac and ":" not in mac and mac != ip:
        raise ValueError(f"Invalid MAC or action: {match[0]}")
    for vlan in vlans.split(","):
        addresses = entry.setdefault("vlans", {}).setdefault(vlan, {})
        if ip in addresses:
            raise ValueError(f"Duplicate source filter: {match[0]}")
        addresses[ip] = {"mac_address": mac} if mac else {}


@register(OS.CISCO_IOSXE, r"show ip verify source")
class ShowIpVerifySourceParser(
    BaseParser[ShowIpVerifySourceResult, "ShowIpVerifySourceResultWithNulls"]
):
    """Parse show ip verify source."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowIpVerifySourceResult:
        """Extract show ip verify source data."""
        result: ShowIpVerifySourceResult = {}
        for raw in output.splitlines():
            line = raw.strip()
            if match := _ROW.fullmatch(line):
                _store(result, match)
            elif re.match(rf"{INTERFACE_NAME}\s+", line):
                raise ValueError(f"Malformed source filter: {line}")
        if not result:
            raise ValueError("No source filters")
        return result
