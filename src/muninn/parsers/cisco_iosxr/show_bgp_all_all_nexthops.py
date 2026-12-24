"""Parse IOS-XR show bgp nexthops and show bgp all all nexthops."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

from ._routing_fields import read_fields

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp_all_all_nexthops import ResultWithNulls

ProcessingSection = Annotated[
    str,
    SchemaDoc(
        "Processing statistic, either `total`, `maximum` or `last_notification`."
    ),
]
NextHopAddress = Annotated[str, SchemaDoc("Next-hop address.")]
TableId = Annotated[
    str,
    SchemaDoc(
        "Routing table ID in hexadecimal, or `null` when the row does not print one."
    ),
]


class Processing(TypedDict, total=False):
    """Nexthop processing statistics."""

    received: str
    bestpaths_deleted: int
    bestpaths_changed: int
    time_spent_seconds: float


class Hop(TypedDict):
    """Next hop table row."""

    status: NotRequired[list[str]]
    metric: NotRequired[int]
    notifications: NotRequired[str]
    last_rib_event: NotRequired[str]
    event_type: NotRequired[str]
    reference_count: str


class Family(TypedDict):
    """Per-family gateway and next hop table."""

    processing: NotRequired[dict[ProcessingSection, Processing]]
    gateway_address_family: NotRequired[str]
    table_id: NotRequired[str]
    gateway_reference_count: NotRequired[int]
    gateway_af_bits: NotRequired[str]
    nexthop_count: NotRequired[int]
    critical_trigger_delay_ms: NotRequired[int]
    non_critical_trigger_delay_ms: NotRequired[int]
    nexthop_version: NotRequired[int]
    rib_version: NotRequired[int]
    epe_table_version: NotRequired[int]
    epe_label_version: NotRequired[int]
    epe_downloaded_version: NotRequired[int]
    epe_standby_version: NotRequired[int]
    nexthops: NotRequired[dict[NextHopAddress, dict[TableId, Hop]]]


class Result(TypedDict):
    """Next hop data by address family."""

    address_families: dict[AddressFamily, Family]


_FIELDS = {
    "Gateway Address Family:": r"(?P<gateway_address_family>.+)",
    "Table ID:": r"(?P<table_id>\S+)",
    "Gateway Reference Count:": r"(?P<gateway_reference_count>\d+)",
    "Gateway AF Bits :": r"(?P<gateway_af_bits>\S+)",
    "Nexthop Count:": r"(?P<nexthop_count>\d+)",
    "Critical Trigger Delay:": r"(?P<critical_trigger_delay_ms>\d+)msec",
    "Non-critical Trigger Delay:": r"(?P<non_critical_trigger_delay_ms>\d+)msec",
    "Nexthop Version:": r"(?P<nexthop_version>\d+), RIB version: (?P<rib_version>\d+)",
    "EPE Table Version:": (
        r"(?P<epe_table_version>\d+), EPE Label version: "
        r"(?P<epe_label_version>\d+)"
    ),
    "EPE Downloaded Version:": (
        r"(?P<epe_downloaded_version>\d+), EPE Standby Version: "
        r"(?P<epe_standby_version>\d+)"
    ),
}
_SECTIONS = {
    "Total Nexthop Processing": "total",
    "Maximum Nexthop Processing": "maximum",
    "Last Notification Processing": "last_notification",
}


def _headers(family: Family, lines: list[str]) -> None:
    stats = None
    for line in lines:
        if line.endswith(" Processing") and line not in _SECTIONS:
            stats = None
        elif line in _SECTIONS:
            stats = family.setdefault("processing", {}).setdefault(_SECTIONS[line], {})
        elif stats is not None and line.startswith("Time Spent: "):
            stats["time_spent_seconds"] = float(line[12:].removesuffix(" secs"))
        elif stats is not None and line.startswith("Received: "):
            stats["received"] = line[10:]
        elif stats is not None and line.startswith("Bestpaths Deleted: "):
            stats["bestpaths_deleted"] = int(line.split()[-1])
        elif stats is not None and line.startswith("Bestpaths Changed: "):
            stats["bestpaths_changed"] = int(line.split()[-1])
        else:
            read_fields(
                family,
                line,
                _FIELDS,
                {
                    "gateway_reference_count",
                    "nexthop_count",
                    "critical_trigger_delay_ms",
                    "non_critical_trigger_delay_ms",
                    "nexthop_version",
                    "rib_version",
                    "epe_table_version",
                    "epe_label_version",
                    "epe_downloaded_version",
                    "epe_standby_version",
                },
            )


def _add_hop(family: Family, address: str, table: str, hop: Hop) -> None:
    tables = family.setdefault("nexthops", {}).setdefault(address, {})
    if table in tables:
        raise ValueError(f"Repeated next hop: {address}")
    tables[table] = hop


def _take_flags(flags: list[str], line: str) -> str:
    """Move leading status flags, such as `[R][NC]`, out of the line."""
    if not line.startswith("["):
        return line
    groups = re.match(r"(?:\[[^]]+\]\s*)+", line)
    if not groups:
        raise ValueError(line)
    flags.extend(re.findall(r"\[([^]]+)\]", groups[0]))
    return line[groups.end() :]


def _rows(family: Family, lines: list[str]) -> None:
    pending = None
    flags: list[str] = []
    for line in lines:
        if re.match(
            r"^(?!\d+:\d+:\d+\.\d+:?\s)[\da-fA-F]*[.:][\da-fA-F.:]+(?:\s|$)", line
        ):
            if pending:
                raise ValueError(line)
            pending, _, line = line.expandtabs().partition(" ")
            line = line.strip()
        if not pending:
            continue
        if not flags and re.fullmatch(r"\d+/\d+", line):
            # A row such as 0.0.0.0 can print only its reference count.
            _add_hop(family, pending, "null", Hop(reference_count=line))
            pending = None
            continue
        line = _take_flags(flags, line)
        if flags and re.match(r"\d+\s", line):
            metric, table, notifications, last, event, refs = line.split()
            if not re.fullmatch(r"\([^)]+\)", event):
                raise ValueError(line)
            hop = Hop(
                status=flags,
                metric=int(metric),
                notifications=notifications,
                last_rib_event=last,
                event_type=event.strip("()"),
                reference_count=refs,
            )
            _add_hop(family, pending, table, hop)
            pending = None
            flags = []
    if pending:
        raise ValueError("Incomplete next hop row")


class BgpNexthopsMixin:
    """Read the next hops of each address family."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING, ParserTag.BGP})
    # Family the command asks for, when its output doesn't print a heading.
    command_family: ClassVar[str | None] = None

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        result = Result(address_families={})
        blocks = re.split(r"(?m)^[ \t]*Address Family: ", output)[1:]
        if not blocks and cls.command_family:
            blocks = [f"{cls.command_family}\n{output}"]
        for block in blocks:
            name, *lines = map(str.strip, block.splitlines())
            family = Family()
            _headers(family, lines)
            if not name or name in result["address_families"]:
                raise ValueError(name)
            if family.get("nexthop_count") == 0 or any(
                line.startswith("Next Hop ") for line in lines
            ):
                family.setdefault("nexthops", {})
            if not family:
                raise ValueError("Missing address family data")
            _rows(family, lines)
            result["address_families"][name] = family
        if not result["address_families"]:
            raise ValueError("Missing BGP address families")
        return result


@register(OS.CISCO_IOSXR, "show bgp all all nexthops")
class ShowBgpAllAllNexthopsParser(
    BgpNexthopsMixin, BaseParser[Result, "ResultWithNulls"]
):
    """Read show bgp all all nexthops."""


@register(OS.CISCO_IOSXR, "show bgp nexthops")
class ShowBgpIpv4NexthopsParser(
    BgpNexthopsMixin, BaseParser[Result, "ResultWithNulls"]
):
    """Read show bgp nexthops, which reports IPv4 unicast."""

    command_family = "IPv4 Unicast"
