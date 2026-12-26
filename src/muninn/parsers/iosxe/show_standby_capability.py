"""Parse IOS-XE HSRP hardware capabilities and group limits."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

from ._cli import NUMBER
from ._fields import cli_lines, is_placeholder
from ._switching import interface_key
from ._switching_ports import port_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_standby_capability import (
        ShowStandbyCapabilityResultWithNulls,
    )


class StandbyCapability(TypedDict):
    """Interface type and potential HSRP support."""

    type_id: NotRequired[int]
    type_name: NotRequired[str]
    hardware_may_support_hsrp: NotRequired[bool]
    potential_max_groups_per_subinterface: NotRequired[int]
    addresses: NotRequired[
        Annotated[
            list[str],
            SchemaDoc("Hex values following the group limit, in printed order."),
        ]
    ]


class ShowStandbyCapabilityResult(TypedDict):
    """Platform and capabilities by interface."""

    platform: str
    interfaces: dict[InterfaceName, StandbyCapability]


_ROW = re.compile(
    rf"({INTERFACE_NAME})\s+({NUMBER})\s+([^*\s][^*]*?)\s+(?:(\*)\s+)?({NUMBER})"
    r"(?:\s+\((0x[\da-fA-F]+),\s*(0x[\da-fA-F]+)\))?"
)


def _row(line: str, heading: str) -> re.Match[str]:
    if row := _ROW.fullmatch(line.strip()):
        return row
    # Type spans a numeric ID and a name. Either may be blank.
    start = heading.index("Type")
    name = re.match(rf"{INTERFACE_NAME}(?=\s)", line)
    extra = (
        max(0, name.end() + 1 - start)
        if name and not line[start : start + 4].strip().isdigit()
        else 0
    )
    start += extra
    marker = heading.index(" H ") + 1 + extra
    limit = heading.index("Potential") + extra
    tail = line[limit:].strip()
    if not tail or tail.startswith("("):
        tail = "- " + tail
    fields = [
        line[:start].strip(),
        line[start : start + 4].strip() or "-",
        line[start + 4 : marker].strip() or "-",
        line[marker:limit].strip(),
        tail,
    ]
    if len(line) > start and (row := _ROW.fullmatch(" ".join(fields).strip())):
        return row
    raise ValueError(f"Invalid standby capability: {line}")


def _capability(row: re.Match[str]) -> StandbyCapability:
    entry = StandbyCapability()
    if row[2].isdecimal():
        entry["type_id"] = int(row[2])
    if not is_placeholder(row[3]):
        entry["type_name"] = row[3]
    if row[4]:
        entry["hardware_may_support_hsrp"] = True
    if row[5].isdecimal():
        entry["potential_max_groups_per_subinterface"] = int(row[5])
    if row[6]:
        entry["addresses"] = [row[6], row[7]]
    return entry


@register(OS.CISCO_IOSXE, "show standby capability")
class ShowStandbyCapabilityParser(
    BaseParser[ShowStandbyCapabilityResult, "ShowStandbyCapabilityResultWithNulls"]
):
    """Parse HSRP hardware capabilities and group limits."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.FHRP})

    @classmethod
    def parse(cls, output: str) -> ShowStandbyCapabilityResult:
        """Keep the hardware marker only where the CLI prints a star."""
        lines = cli_lines(output, aligned=True)
        legend = (
            re.fullmatch(r"(\S+)\s+\* indicates hardware may support HSRP", lines[0])
            if lines
            else None
        )
        if not legend or len(lines) < 4:
            raise ValueError(f"Incomplete standby capability table: {lines}")
        if (
            lines[1].strip() != "|"
            or lines[2].split()
            != "Interface Type H Potential Max Groups per subin".split()
        ):
            raise ValueError(f"Invalid standby capability heading: {lines[1:3]}")
        interfaces: dict[str, StandbyCapability] = {}
        for line in port_lines(lines[3:], 0, lines[2].index("Type")):
            row = _row(line, lines[2])
            name = interface_key(row, interfaces)
            interfaces[name] = _capability(row)
        return ShowStandbyCapabilityResult(platform=legend[1], interfaces=interfaces)
