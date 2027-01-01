"""Parser for 'show vrrp brief' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._columns import MISSING, NUMBER, is_unset
from ._fields import add, sparse_row
from .show_vrrp import VrrpFamily, VrrpGroup

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_vrrp_brief import ShowVrrpBriefResultWithNulls


class VrrpBriefEntry(TypedDict):
    """Schema for a single VRRP brief entry."""

    group: int
    priority: NotRequired[int]
    time: NotRequired[int]
    owner: NotRequired[bool]
    preempt: NotRequired[bool]
    state: str
    master_address: NotRequired[str]
    master_router_is_local: NotRequired[bool]
    group_address: NotRequired[str]
    address_family: NotRequired[str]


class VrrpGroupContainer(TypedDict):
    """VRRP address families sharing a group number."""

    address_families: dict[VrrpFamily, VrrpBriefEntry]


class VrrpInterfaceEntry(TypedDict):
    """Schema for VRRP groups under a single interface."""

    groups: dict[VrrpGroup, VrrpGroupContainer]


class ShowVrrpBriefResult(TypedDict):
    """Schema for 'show vrrp brief' parsed output."""

    interfaces: dict[InterfaceName, VrrpInterfaceEntry]


# Only the newer layout prints an A-F column. Older rows can leave Own blank.
_ROW_PATTERN = re.compile(
    r"^\s*(?P<interface>\S+)\s+(?P<group>\d+)\s+"
    r"(?:(?P<af>IPv[46])\s+)?"
    rf"(?P<priority>{NUMBER})\s+(?P<time>{NUMBER})\s+"
    rf"(?:(?P<owner>[YN]|{MISSING})\s+)?(?P<preempt>[YN]|{MISSING})\s+"
    r"(?P<state>\S+)(?P<gap>\s+)(?P<master>\S+)(?:\s+(?P<group_addr>\S+))?\s*$",
    re.IGNORECASE,
)
_ROW_START = re.compile(
    rf"^\s*{INTERFACE_NAME}\s+(?:\S+\s+IPv[46]\s+|\d+\s+\S+\s+\S+\s+\S+\s+)"
)
_WRAPPED_INTERFACE = re.compile(
    rf"(?m)^([ \t]*{INTERFACE_NAME})[ \t]*\r?\n(?=[ \t]*\d+\s)"
)


@register(
    OS.CISCO_IOSXE,
    rf"show vrrp interface (?P<interface>{INTERFACE_ARGUMENT}) brief",
    doc_template="show vrrp interface <interface> brief",
)
@register(OS.CISCO_IOSXE, "show vrrp brief")
@register(OS.CISCO_IOS, "show vrrp brief")
@register(OS.CISCO_IOSXE, "show vrrp brief all")
class ShowVrrpBriefParser(
    BaseParser[ShowVrrpBriefResult, "ShowVrrpBriefResultWithNulls"]
):
    """Parser for 'show vrrp brief' command.

    Example output (VRRPv2):
        Interface          Grp Pri Time  Own Pre State   Master addr     Group addr
        Gi3.420            10  100 3609       Y  Master  10.13.120.1     10.13.120.254

    Example output (VRRPv3):
        Interface          Grp  A-F Pri  Time Own Pre State   Master addr/Group addr
        Vl10                 1 IPv4 150     0  N   Y  MASTER  10.1.0.1(local) 10.1.0.3
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.FHRP})

    @classmethod
    def parse(cls, output: str) -> ShowVrrpBriefResult:
        """Index each brief row by interface, group, and address family."""
        interfaces: dict[str, VrrpInterfaceEntry] = {}
        for line in _WRAPPED_INTERFACE.sub(r"\1 ", output).splitlines():
            # Pri, Time, Own and Pre occupy 4, 6, 4 and 4 columns after A-F.
            row = line
            if family := re.match(r"^\s*\S+\s+\d+\s+IPv[46]\b", line, re.I):
                end = family.end()
                row = sparse_row(line, (end, end + 4, end + 10, end + 14, end + 18))
            match = _ROW_PATTERN.match(row)
            if not match or (match["af"] and not match["owner"]):
                if _ROW_START.match(line):
                    raise ValueError(f"Invalid VRRP row: {line}")
                continue

            name = canonical_interface_name(match["interface"], os=OS.CISCO_IOSXE)
            groups = interfaces.setdefault(name, VrrpInterfaceEntry(groups={}))[
                "groups"
            ]
            group = groups.setdefault(
                match["group"], VrrpGroupContainer(address_families={})
            )
            entry = _build_entry(match)
            add(
                group["address_families"],
                entry.get("address_family", "IPv4"),
                entry,
                line,
            )

        if not interfaces:
            raise ValueError("No VRRP entries found in output")
        return ShowVrrpBriefResult(interfaces=interfaces)


def _build_entry(match: re.Match[str]) -> VrrpBriefEntry:
    """Keep the printed family only on rows with an A-F column."""
    entry = VrrpBriefEntry(group=int(match["group"]), state=match["state"].lower())
    if match["priority"].isdecimal():
        entry["priority"] = int(match["priority"])
    if match["time"].isdecimal():
        entry["time"] = int(match["time"])
    if af := match["af"]:
        entry["address_family"] = af
    if owner := match["owner"]:
        if not is_unset(owner):
            entry["owner"] = owner.upper() == "Y"
    elif not match["af"]:
        entry["owner"] = False
    if not is_unset(match["preempt"]):
        entry["preempt"] = match["preempt"].upper() == "Y"
    _addresses(entry, match)
    return entry


def _addresses(entry: VrrpBriefEntry, match: re.Match[str]) -> None:
    """Keep a lone address in its printed column."""
    master, group = match["master"], match["group_addr"]
    # An empty master column leaves the group address well past the state.
    if not group and len(match["gap"]) > 8:
        master, group = "", master
    if not is_unset(master):
        entry["master_address"] = master.removesuffix("(local)")
        if master.endswith("(local)"):
            entry["master_router_is_local"] = True
    if group and not is_unset(group):
        entry["group_address"] = group
