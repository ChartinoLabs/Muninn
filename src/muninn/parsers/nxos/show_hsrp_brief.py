"""Parse the IPv4 and IPv6 group table in NX-OS 'show hsrp brief'."""

import re
from ipaddress import ip_address
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import aligned_cells, insert, placeholder
from muninn.parsers.nxos._tables import raw_lines
from muninn.parsers.nxos.show_hsrp_all import GroupNumber
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_hsrp_brief import ShowHsrpBriefResultWithNulls


class HsrpBriefGroup(TypedDict):
    """One group row, including the parenthesized group address qualifier."""

    priority: NotRequired[int]
    preempt: NotRequired[bool]
    state: str
    active_router: NotRequired[str]
    standby_router: NotRequired[str]
    virtual_ip: NotRequired[str]
    virtual_ip_type: NotRequired[str]


class HsrpBriefFamily(TypedDict):
    """Group numbers within one address family."""

    groups: dict[GroupNumber, HsrpBriefGroup]


class HsrpBriefInterface(TypedDict):
    """Address families reported on an interface."""

    address_families: dict[AddressFamily, HsrpBriefFamily]


class ShowHsrpBriefResult(TypedDict):
    """HSRP groups by interface, address family, and number."""

    interfaces: dict[InterfaceName, HsrpBriefInterface]


_ROW = re.compile(
    rf"(?P<interface>{INTERFACE_NAME})\s+(?P<group>\d+)\s+"
    r"(?:(?P<ipv6>\*)\s+)?+(?P<priority>\S+)\s+(?:(?P<preempt>P)\s+)?+"
    r"(?P<state>\S+)(?P<addresses>(?:\s+[^\s()]+){0,3})"
    r"(?:\s+\((?P<kind>[^)]+)\))?"
)


def _addresses(row: re.Match[str]) -> list[str]:
    """Allow blank cells and account for wide IPv6 addresses moving later cells."""
    data = row["addresses"]
    first = max(9 - len(row["state"]), 1)
    # Each address occupies 15 characters plus two spaces unless it overflows.
    second = first + 17
    if (peer := re.search(r"\S+", data)) and peer.start() < second - 8:
        second = max(second, peer.end() + 2)
    cells = aligned_cells(data, (first, second, second + 17))
    if row["kind"] and not cells[2]:
        raise ValueError(f"Missing HSRP group address: {row[0]}")
    for index, value in enumerate(cells):
        if placeholder(value) or (index < 2 and value == "local"):
            continue
        try:
            version = ip_address(value).version
        except ValueError as exc:
            raise ValueError(f"Invalid HSRP address: {row[0]}") from exc
        if version != (6 if row["ipv6"] else 4):
            raise ValueError(f"Wrong HSRP address family: {row[0]}")
    return cells


def _group(row: re.Match[str]) -> HsrpBriefGroup:
    group = HsrpBriefGroup(state=row["state"])
    if not placeholder(row["priority"]):
        if not row["priority"].isdecimal():
            raise ValueError(f"Invalid HSRP priority: {row[0]}")
        group["priority"] = int(row["priority"])
    if row["preempt"]:
        group["preempt"] = True
    active, standby, vip = _addresses(row)
    if not placeholder(active):
        group["active_router"] = active
    if not placeholder(standby):
        group["standby_router"] = standby
    if not placeholder(vip):
        group["virtual_ip"] = vip
    if row["kind"]:
        group["virtual_ip_type"] = row["kind"]
    return group


@register(OS.CISCO_NXOS, "show hsrp brief")
class ShowHsrpBriefParser(
    BaseParser[ShowHsrpBriefResult, "ShowHsrpBriefResultWithNulls"]
):
    """Read HSRP group rows, using the asterisk to identify IPv6 groups."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.FHRP})

    @classmethod
    def parse(cls, output: str) -> ShowHsrpBriefResult:
        """Parse 'show hsrp brief' output."""
        interfaces: dict[str, HsrpBriefInterface] = {}
        rows = iter(raw_lines(output))
        in_table = False
        for raw in rows:
            line = raw.strip()
            if (
                line.startswith(("*:IPv6 group", "P indicates configured"))
                or line == "|"
            ):
                continue
            if re.match(r"Interface\s+Grp\s+Prio\s+", line):
                in_table = True
                continue
            if not in_table and not INTERFACE_NAME_RE.match(line):
                continue
            if INTERFACE_NAME_RE.fullmatch(line):
                line += " " + next(rows, "")
            if not (row := _ROW.fullmatch(line)):
                raise ValueError(f"Invalid HSRP brief row: {line}")
            name = canonical_interface_name(row["interface"], os=OS.CISCO_NXOS)
            interface = interfaces.setdefault(name, {"address_families": {}})
            af = "IPv6" if row["ipv6"] else "IPv4"
            family = interface["address_families"].setdefault(af, {"groups": {}})
            insert(family["groups"], row["group"], _group(row), line)

        if not interfaces:
            raise ValueError("No HSRP brief groups found")
        return {"interfaces": interfaces}
