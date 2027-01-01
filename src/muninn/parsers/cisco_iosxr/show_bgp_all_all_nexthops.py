"""Parse IOS-XR show bgp nexthops and show bgp all all nexthops."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import placeholder
from ._routing_fields import read_fields

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp_all_all_nexthops import ResultWithNulls

ProcessingSection = Annotated[
    str,
    SchemaDoc(
        "Processing statistic, either `total`, `maximum` or `last_notification`."
    ),
]
Color = Annotated[str, SchemaDoc("Next-hop color following the C: marker.")]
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


class HopRow(TypedDict):
    """Next hop table row."""

    status: NotRequired[list[str]]
    metric: NotRequired[int]
    notifications: NotRequired[str]
    last_rib_event: NotRequired[str]
    event_type: NotRequired[str]
    reference_count: str


class Hop(HopRow):
    """Plain row and any colored rows for the same address and table."""

    colors: NotRequired[dict[Color, HopRow]]


class ColoredOnly(TypedDict):
    """A table with no plain row, so there is no plain reference count."""

    colors: dict[Color, HopRow]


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
    nexthops: NotRequired[dict[NextHopAddress, dict[TableId, Hop | ColoredOnly]]]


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
            seconds = line.partition(":")[2].strip().removesuffix(" secs")
            if not placeholder(seconds):
                stats["time_spent_seconds"] = float(seconds)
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


def _add_hop(
    family: Family, address: str, table: str, color: str | None, row: HopRow
) -> None:
    tables = family.setdefault("nexthops", {}).setdefault(address, {})
    if color is not None:
        for pair in (row["reference_count"], row.get("notifications")):
            if pair and not re.fullmatch(r"\d+/\d+", pair):
                raise ValueError(f"Invalid pair for {address} C:{color}: {pair}")
        entry = tables.setdefault(table, ColoredOnly(colors={}))
        colors = entry.setdefault("colors", {})
        if color in colors:
            raise ValueError(f"Repeated next hop: {address} C:{color} {table}")
        colors[color] = row
    else:
        existing = tables.get(table)
        if existing is not None and "reference_count" in existing:
            raise ValueError(f"Repeated next hop: {address} {table}")
        hop = Hop(**row)
        if existing:
            hop["colors"] = existing["colors"]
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


_ROW_START = re.compile(
    r"^(?!\d+:\d+:\d+\.\d+:?\s)([\da-fA-F]*[.:][\da-fA-F.:]+)"
    r"(?:\s+C:(\d+))?(?:\s+|$)"
)


def _columns(flags: list[str], line: str) -> tuple[str, HopRow] | None:
    if not flags and re.fullmatch(r"\d+/\d+", line):
        return "null", HopRow(reference_count=line)
    values = _take_flags(flags, line)
    if not flags or not values:
        return None
    columns = values.split()
    if not (columns[0].isdecimal() or (len(columns) == 6 and placeholder(columns[0]))):
        return None
    if len(columns) != 6 or not re.fullmatch(r"\([^)]+\)", columns[4]):
        raise ValueError(line)
    metric, table, notifications, last, event, refs = columns
    row = HopRow(status=flags, reference_count=refs)
    if not placeholder(metric):
        row["metric"] = int(metric)
    if not placeholder(notifications):
        row["notifications"] = notifications
    if not placeholder(last):
        row["last_rib_event"] = last
    if not placeholder(event[1:-1]):
        row["event_type"] = event[1:-1]
    return table, row


def _rows(family: Family, lines: list[str]) -> None:
    pending = None
    flags: list[str] = []
    for line in lines:
        if match := _ROW_START.match(line):
            if pending:
                raise ValueError(f"Incomplete next hop row: {pending.string}")
            pending = match
            line = line[match.end() :]
            if line.startswith("C:"):
                raise ValueError(match.string)
        if pending and (columns := _columns(flags, line)):
            table, row = columns
            _add_hop(family, pending[1], table, pending[2], row)
            pending = None
            flags = []
    if pending:
        raise ValueError(f"Incomplete next hop row: {pending.string}")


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
        single_family = not blocks and cls.command_family is not None
        if single_family:
            blocks = [f"{cls.command_family}\n{output}"]
        for block in blocks:
            name, *lines = map(str.strip, block.splitlines())
            family = Family()
            _headers(family, lines)
            if family.get("nexthop_count") == 0 or any(
                line.startswith("Next Hop ") for line in lines
            ):
                family.setdefault("nexthops", {})
            if not family:
                raise ValueError("Missing address family data")
            _rows(family, lines)
            if single_family:
                address = next(iter(family.get("nexthops", {})), "")
                name = family.get(
                    "gateway_address_family", "IPv6 Unicast" if ":" in address else name
                )
            if not name or name in result["address_families"]:
                raise ValueError(name)
            result["address_families"][name] = family
        if not result["address_families"]:
            raise ValueError("Missing BGP address families")
        return result


@register(OS.CISCO_IOSXR, "show bgp all all nexthops")
class ShowBgpAllAllNexthopsParser(
    BgpNexthopsMixin, BaseParser[Result, "ResultWithNulls"]
):
    """Read show bgp all all nexthops."""


@register(OS.CISCO_IOSXR, "show bgp ipv6 unicast nexthops")
@register(OS.CISCO_IOSXR, "show bgp nexthops")
class ShowBgpIpv4NexthopsParser(
    BgpNexthopsMixin, BaseParser[Result, "ResultWithNulls"]
):
    """Read single-family IPv4 or IPv6 next hops."""

    command_family = "IPv4 Unicast"
