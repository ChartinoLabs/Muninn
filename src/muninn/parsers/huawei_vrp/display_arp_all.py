"""Parse Huawei VRP 'display arp all' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import (
    count,
    insert,
    lines,
    port_name,
    totals,
)
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import NeighborAddress, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_arp_all import DisplayArpAllResultWithNulls


MacAddress = Annotated[str, SchemaDoc("MAC address associated with the IP address.")]


class ArpEntry(TypedDict):
    """ARP binding and optional expiry and VLAN information."""

    interface: str
    type: NotRequired[str]
    expire_minutes: NotRequired[int]
    vlan: NotRequired[int]
    cevlan: NotRequired[int]


Bindings = dict[NeighborAddress, dict[MacAddress, ArpEntry]]


class DisplayArpAllResult(TypedDict, total=False):
    """Bindings in the unnamed table and in each printed VPN instance."""

    entries: Bindings
    vpn_instances: dict[VrfName, Bindings]
    total: int
    dynamic: int
    static: int
    interface: int
    remote: int
    redirect: int


_ROW = re.compile(
    rf"({IPV4_ADDRESS})\s+(\S+)\s+"
    r"(?:(\d+|--?|(?i:N/A))\s+)?(?:(\S+(?:\s+-)?)\s+)??"
    rf"(\d*{INTERFACE_NAME})(?:\s+(\S+))?"
)
_VLAN = re.compile(r"(\d+|--?)/(\d+|--?)")
_COUNTS = ("Total", "Dynamic", "Static", "Interface")


def _vlan(entry: ArpEntry, match: re.Match[str]) -> None:
    for key, value in zip(("vlan", "cevlan"), match.groups(), strict=True):
        if (number := count(value, match[0])) is not None:
            insert(cast(dict, entry), key, number, match[0])


def _binding(result: DisplayArpAllResult, line: str, *, brief: bool) -> ArpEntry:
    match = _ROW.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid ARP binding: {line}")
    address, mac, expire, kind, port, tail = match.groups()
    entry = ArpEntry(interface=port_name(port, line))
    if populated(kind):
        entry["type"] = kind
    if populated(expire):
        entry["expire_minutes"] = int(expire)
    if brief and populated(tail):
        vlan = _VLAN.fullmatch(tail)
        if not vlan:
            raise ValueError(f"Invalid ARP VLAN: {line}")
        _vlan(entry, vlan)
    if not brief and populated(tail):
        bindings = result.setdefault("vpn_instances", {}).setdefault(tail, {})
    else:
        bindings = result.setdefault("entries", {})
    insert(bindings.setdefault(address, {}), mac, entry, line)
    return entry


def _heading(rows: list[str]) -> bool:
    header = " ".join(rows.pop(0).split())
    prefix = "IP ADDRESS MAC ADDRESS EXPIRE(M) TYPE INTERFACE"
    if header == prefix + " VLAN/CEVLAN":
        return True
    if header not in (prefix, prefix + " VPN-INSTANCE") or not rows:
        raise ValueError(f"Invalid ARP heading: {header}")
    second = rows.pop(0)
    if not re.fullmatch(r"VLAN/CEVLAN(?:\(SIP/DIP\))?(?:\s+PVC)?", second):
        raise ValueError(f"Invalid ARP heading: {second}")
    return header == prefix


@register(OS.HUAWEI_VRP, "display arp brief")
@register(OS.HUAWEI_VRP, "display arp all")
class DisplayArpAllParser(
    BaseParser[DisplayArpAllResult, "DisplayArpAllResultWithNulls"]
):
    """Parse 'display arp all'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> DisplayArpAllResult:
        """Read all or brief bindings, including wrapped VLAN columns."""
        rows = lines(output)
        brief = _heading(rows)
        if not rows:
            raise ValueError("Missing ARP table")
        names = _COUNTS
        if rows[-1].startswith("Redirect:") and len(rows) > 1:
            redirect = rows.pop()
            rows[-1] += " " + redirect
            names += ("Remote", "Redirect")
        result = cast(DisplayArpAllResult, totals(rows.pop(), names))
        entry = None
        for line in rows:
            if entry is not None and (vlan := _VLAN.fullmatch(line)):
                _vlan(entry, vlan)
                entry = None
            else:
                entry = _binding(result, line, brief=brief)
        if result.get("total") == 0 and not rows:
            result["entries"] = {}
        return result
