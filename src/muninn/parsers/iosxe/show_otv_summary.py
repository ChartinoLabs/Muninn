"""Parse IOS-XE show otv summary output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli import NUMBER, PLACEHOLDER
from ._fields import CELL, add, cli_lines, is_placeholder, sparse_row

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_otv_summary import ShowOtvSummaryResultWithNulls


OverlayId = Annotated[str, SchemaDoc("OTV overlay number.")]


class Overlay(TypedDict, total=False):
    """Overlay VPN settings and state."""

    vpn_name: str
    control_group: str
    data_groups: list[str]
    join_interface: str
    state: str


class ShowOtvSummaryResult(TypedDict):
    """OTV site and overlay summary."""

    site_bridge_domain: NotRequired[int]
    overlays: dict[OverlayId, Overlay]
    total_overlays: NotRequired[int]


_HEADER = "Overlay VPN Name Control Group Data Group(s) Join Interface State"
_SITE = re.compile(rf"OTV Configuration Information, Site Bridge-Domain:\s*({NUMBER})")
_TOTAL = re.compile(rf"Total Overlay\(s\):\s*({NUMBER})")
_ROW = re.compile(
    rf"(\d+)\s+({CELL})\s+({IPV4_ADDRESS}|{PLACEHOLDER})\s+"
    rf"({IPV4_PREFIX}|{PLACEHOLDER})\s+({INTERFACE_NAME}|{PLACEHOLDER})\s+({CELL})"
)


def _overlay_row(line: str) -> re.Match[str] | None:
    if match := _ROW.fullmatch(line):
        return match
    # A VPN name filling its column can run into the control group.
    if re.match(r"^\d+ +\S{16}$", line[:24]) and line[24:25].isdigit():
        line = line[:24] + " " + line[24:]
    return _ROW.fullmatch(sparse_row(line, (7, 23, 39, 57, 72)))


def _overlay(match: re.Match[str]) -> Overlay:
    entry = Overlay()
    if not is_placeholder(match[2]):
        entry["vpn_name"] = match[2]
    if not is_placeholder(match[3]):
        entry["control_group"] = match[3]
    if not is_placeholder(match[4]):
        entry["data_groups"] = [match[4]]
    if not is_placeholder(match[5]):
        entry["join_interface"] = canonical_interface_name(match[5], os=OS.CISCO_IOSXE)
    if not is_placeholder(match[6]):
        entry["state"] = match[6]
    return entry


def _summary_lines(output: str, result: ShowOtvSummaryResult) -> list[str]:
    output = re.sub(
        rf"(?m)^(\d+[ \t]+\S{{16,}})[ \t]*\r?\n[ \t]+(?={IPV4_ADDRESS}\s)",
        r"\1 ",
        output,
    )
    lines = cli_lines(output)
    if lines and (site := _SITE.fullmatch(lines[0])):
        lines.pop(0)
        if site[1].isdecimal():
            result["site_bridge_domain"] = int(site[1])
    return lines


@register(OS.CISCO_IOSXE, "show otv summary")
class ShowOtvSummaryParser(
    BaseParser[ShowOtvSummaryResult, "ShowOtvSummaryResultWithNulls"]
):
    """Parse show otv summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.L2VPN, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOtvSummaryResult:
        """Read the CLI output."""
        result = ShowOtvSummaryResult(overlays={})
        current = None
        total = None
        for line in _summary_lines(output, result):
            if total:
                raise ValueError(f"Unexpected row after OTV total: {line}")
            if " ".join(line.split()) == _HEADER:
                current = None
            elif total := _TOTAL.fullmatch(line):
                if total[1].isdecimal():
                    result["total_overlays"] = int(total[1])
            elif match := _overlay_row(line):
                current = _overlay(match)
                add(result["overlays"], match[1], current, line)
            elif current is not None and re.fullmatch(IPV4_PREFIX, line):
                current.setdefault("data_groups", []).append(line)
            else:
                raise ValueError(f"Invalid OTV summary row: {line}")
        if not result["overlays"]:
            raise ValueError("Missing OTV overlays")
        return result
