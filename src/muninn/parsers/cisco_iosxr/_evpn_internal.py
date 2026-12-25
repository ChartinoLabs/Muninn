"""Shared table and multipath layout of IOS-XR EVPN internal IDs and labels."""

import re
from collections.abc import Callable, Iterator
from typing import Annotated, NotRequired, TypedDict, TypeVar

from muninn.patterns import IPV4_ADDRESS, SEPARATOR_DASH_SPACE
from muninn.schema import SchemaDoc

from ._cli_lines import Lines, check_new, placeholder
from ._l2_lines import l2_lines
from .show_evpn_ethernet_segment import ESI_RE

PathType = Annotated[str, SchemaDoc("Path list name, such as MAC or EAD/ES.")]
_Entry = TypeVar("_Entry")


class Resolution(TypedDict):
    """Multipath resolution status and explanation."""

    resolved: str
    mode: str
    options: NotRequired[str]
    reason: NotRequired[str]


def resolution(lines: Lines) -> Resolution | None:
    """Read the resolution flags and optional failure reason."""
    row = lines.take(r"Multi-paths resolved: (\S+) \(([^)]+)\)(?: \(([^)]+)\))?")
    if not row:
        return None
    status = Resolution(resolved=row[1], mode=row[2])
    if row[3]:
        status["options"] = row[3]
    if (reason := lines.take(r"Reason: (.+)")) and not placeholder(reason[1]):
        status["reason"] = reason[1]
    return status


def read_table(
    output: str, column: str, parse_entry: Callable[[Lines, str, str], _Entry]
) -> dict[str, dict[str, dict[str, _Entry]]]:
    """Index rows by VPN, Ethernet segment, and Ethernet tag."""
    lines = l2_lines(output)
    prefix = r"VPN-ID\s+Encap" + ("|EVI" if column == "Label" else "")
    header = lines.require(rf"({prefix})\s+Ethernet Segment Id\s+EtherTag\s+{column}")
    lines.require(SEPARATOR_DASH_SPACE)
    encap = r"(?P<encap>\S+)\s+" if header[1] != "EVI" else ""
    pattern = rf"(\d+)\s+{encap}({ESI_RE.pattern})\s+(\d+)(?:\s+(\S+))?"
    rows: dict[str, dict[str, dict[str, _Entry]]] = {}
    while row := lines.take(pattern):
        esi, tag, value = row.groups()[-3:]
        tags = rows.setdefault(row[1], {}).setdefault(esi, {})
        check_new(tags, tag, row[0])
        if (
            column == "Label"
            and value
            and not placeholder(value)
            and not value.isdigit()
        ):
            raise ValueError(row[0])
        tags[tag] = parse_entry(lines, row.groupdict().get("encap", ""), value or "")
    if lines.line or not rows:
        raise ValueError(lines.line or "Missing EVPN internal table rows")
    return rows


def summary_rows(lines: Lines) -> Iterator[re.Match[str]]:
    """Read summary paths with hexadecimal path identifiers."""
    if lines.take("Summary pathlist:"):
        while row := lines.take(
            rf"(0x[\da-fA-F]+)\s+(?:\((\S+)\)\s+)?({IPV4_ADDRESS})(?:\s+(\S+))?"
        ):
            yield row


def path_rows(lines: Lines) -> Iterator[tuple[str, re.Match[str]]]:
    """Carry the path list name onto wrapped next hops."""
    lines.take("Pathlists:")
    kind = ""
    while row := lines.take(
        rf"(?:([^()\s]+)\s+)?(?:\((\S+)\)\s+)?({IPV4_ADDRESS})"
        r"(?:\s+\((\S+)\))?(?:\s+(\S+))?"
    ):
        kind = row[1] or kind
        if not kind or (row[2] and row[4]):
            raise ValueError(row[0])
        yield kind, row
