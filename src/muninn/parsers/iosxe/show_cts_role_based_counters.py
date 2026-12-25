"""Parse IOS-XE show cts role-based counters output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines, has_value, table_fields
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cts_role_based_counters import (
        ShowCtsRoleBasedCountersResultWithNulls,
    )


SourceGroup = Annotated[str, SchemaDoc("Source security group tag or wildcard (*).")]
DestinationGroup = Annotated[
    str, SchemaDoc("Destination security group tag or wildcard (*).")
]


class Counters(TypedDict):
    """Software and hardware counts for a group pair."""

    sw_denied: NotRequired[int]
    hw_denied: NotRequired[int]
    sw_permitted: NotRequired[int]
    hw_permitted: NotRequired[int]
    sw_monitor: NotRequired[int]
    hw_monitor: NotRequired[int]


class Family(TypedDict):
    """Counters by source and destination group."""

    groups: dict[SourceGroup, dict[DestinationGroup, Counters]]


class ShowCtsRoleBasedCountersResult(TypedDict):
    """Role-based counters by IP family."""

    families: dict[AddressFamily, Family]


def _counters(row: str, values: list[str]) -> Counters:
    counters = Counters()
    if any(has_value(v) and not v.isdecimal() for v in values):
        raise ValueError(f"Invalid role-based counter: {row}")
    sw_d, hw_d, sw_p, hw_p, sw_m, hw_m = values
    if has_value(sw_d):
        counters["sw_denied"] = int(sw_d)
    if has_value(hw_d):
        counters["hw_denied"] = int(hw_d)
    if has_value(sw_p):
        counters["sw_permitted"] = int(sw_p)
    if has_value(hw_p):
        counters["hw_permitted"] = int(hw_p)
    if has_value(sw_m):
        counters["sw_monitor"] = int(sw_m)
    if has_value(hw_m):
        counters["hw_monitor"] = int(hw_m)
    return counters


def _family(lines: Lines) -> Family:
    header = lines.expect(
        r"From\s+To\s+SW-Denied\s+HW-Denied\s+SW-Permitt\s+HW-Permitt"
        r"\s+SW-Monitor\s+HW-Monitor"
    )
    family = Family(groups={})
    while row := lines.take(r"(?:\d+|\*)\s+(?:\d+|\*)\s+.+"):
        source, dest, *values = table_fields(row[0], header[0])
        if not dest:
            raise ValueError(f"Missing destination: {row[0]}")
        destinations = family["groups"].setdefault(source, {})
        if dest in destinations:
            raise ValueError(f"Duplicate group pair: {row[0]}")
        destinations[dest] = _counters(row[0], values)
    if not family["groups"]:
        raise ValueError(f"Expected role-based counters, got: {lines.next_line}")
    return family


@register(
    OS.CISCO_IOSXE,
    r"show cts role-based counters from (?P<source_sgt>\d+)"
    r"(?: to (?P<destination_sgt>\d+))?(?: (?P<family>ipv[46]))?",
    doc_template="show cts role-based counters from <source-sgt> "
    "[to <destination-sgt>] [<family>]",
)
@register(
    OS.CISCO_IOSXE,
    r"show cts role-based counters(?: default)? (?P<family>ipv[46])",
    doc_template="show cts role-based counters [default] <family>",
)
@register(OS.CISCO_IOSXE, "show cts role-based counters default")
@register(OS.CISCO_IOSXE, "show cts role-based counters")
class ShowCtsRoleBasedCountersParser(
    BaseParser[
        ShowCtsRoleBasedCountersResult, "ShowCtsRoleBasedCountersResultWithNulls"
    ]
):
    """Parse show cts role-based counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCtsRoleBasedCountersResult:
        """Read each address family independently."""
        lines = Lines.cts(
            output,
            r"show cts role-based counters"
            r"(?: default| from \d+(?: to \d+)?)?(?: ipv[46])?",
        )
        result = ShowCtsRoleBasedCountersResult(families={})
        while header := lines.take(r"Role-based (IPv[46]) counters"):
            if header[1] in result["families"]:
                raise ValueError(f"Duplicate family: {header[0]}")
            result["families"][header[1]] = _family(lines)
        lines.finish()
        if not result["families"]:
            raise ValueError("Missing role-based counters")
        return result
