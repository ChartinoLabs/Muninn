"""Parse IOS-XE RSVP fast-reroute protection."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.exceptions import EmptyOutputError
from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.patterns import INTERFACE_NAME, SEPARATOR_DASH_SPACE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._mpls import PLACEHOLDER, has_value
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_rsvp_fast_reroute import (
        ShowIpRsvpFastRerouteResultWithNulls,
    )


LspName = Annotated[str, SchemaDoc("Protected LSP or printed sub-LSP identifier.")]


class Protection(TypedDict):
    """Protection on one interface, retaining bandwidth suffixes."""

    bandwidth_bps: NotRequired[str]
    bandwidth_type: NotRequired[str]
    backup_tunnel: NotRequired[str]
    backup_label: NotRequired[str]
    state: NotRequired[str]
    level: NotRequired[str]
    type: NotRequired[str]


class ShowIpRsvpFastRerouteResult(TypedDict):
    """Point-to-point and point-to-multipoint protection."""

    p2p: dict[LspName, dict[InterfaceName, Protection]]
    p2mp: NotRequired[dict[LspName, dict[InterfaceName, Protection]]]


_ROW = (
    rf"(\S+)\s+({INTERFACE_NAME})\s+"
    rf"(?:([^\s:]+):([^\s:]+)|{PLACEHOLDER})\s+"
    rf"(?:({INTERFACE_NAME}|{PLACEHOLDER}):([^\s:]+)|{PLACEHOLDER})\s+(\S+)"
)
_COLUMNS = r"\s+I/F\s+BPS:Type\s+Tunnel:Label\s+State"


def _protection(row: re.Match[str]) -> Protection:
    entry: Protection = {}
    if has_value(row[3]):
        entry["bandwidth_bps"] = row[3]
    if has_value(row[4]):
        entry["bandwidth_type"] = row[4]
    if has_value(row[5]):
        entry["backup_tunnel"] = canonical_interface_name(row[5], os=OS.CISCO_IOSXE)
    if has_value(row[6]):
        entry["backup_label"] = row[6]
    if has_value(row[7]):
        entry["state"] = row[7]
    if row.lastindex == 9:
        if has_value(row[8]):
            entry["level"] = row[8]
        if has_value(row[9]):
            entry["type"] = row[9]
    return entry


def _rows(lines: Lines, pattern: str) -> dict[str, dict[str, Protection]]:
    paths: dict[str, dict[str, Protection]] = {}
    separator = lines.expect(SEPARATOR_DASH_SPACE)[0]
    columns = [m.start() for m in re.finditer("-+", separator)]
    while (
        lines.rows
        and lines.next_line != "P2MP"
        and not lines.next_line.startswith("* ")
    ):
        line = lines.rows.popleft()
        if len(columns) >= 2 and " " not in line and len(line) >= columns[1]:
            line += " " + lines.expect(r".+")[0]
        row = re.fullmatch(pattern, line)
        if not row:
            # Use the printed positions when a column is blank or the LSP
            # reaches the first character of the protecting interface.
            cells = [
                line[start:end].strip() or "-"
                for start, end in zip(columns, [*columns[1:], None], strict=True)
            ]
            row = re.fullmatch(pattern, " ".join(cells))
        if not row:
            raise ValueError(f"Invalid protected LSP: {line}")
        name = canonical_interface_name(row[2], os=OS.CISCO_IOSXE)
        interfaces = paths.setdefault(row[1], {})
        if name in interfaces:
            raise ValueError(f"Duplicate protected LSP: {row[0]}")
        interfaces[name] = _protection(row)
    return paths


@register(OS.CISCO_IOSXE, "show ip rsvp fast-reroute")
class ShowIpRsvpFastRerouteParser(
    BaseParser[ShowIpRsvpFastRerouteResult, "ShowIpRsvpFastRerouteResultWithNulls"]
):
    """Parse IOS-XE RSVP fast-reroute protection."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowIpRsvpFastRerouteResult:
        """Read both protection tables and validate the trailing legend."""
        lines = Lines(command_body(output, cls.command))
        lines.expect(r"P2P\s+Protect\s+BW\s+Backup")
        lines.expect("Protected LSP" + _COLUMNS + r"\s+Level\s+Type")
        p2p = _rows(lines, _ROW + r"\s+(\S+)\s+(\S+)")
        result: ShowIpRsvpFastRerouteResult = {"p2p": p2p}
        if lines.take("P2MP"):
            lines.expect(r"\*Protected Sub-LSP\s+Protect\s+BW\s+Backup")
            lines.expect(r"src_lspid\[subid\]->dst_tunid" + _COLUMNS)
            result["p2mp"] = _rows(lines, _ROW)
        if lines.take(
            r"\* Sub-LSP identifier format: <TunSrc>_<LSP_ID>"
            r"\[SubgroupID\]-><TunDst>_<Tun_ID>"
        ):
            lines.expect(r"Note: Sub-LSP identifier may be truncated\.")
            lines.expect(r"Use 'detail' display for the complete key\.")
        lines.finish()
        if not p2p and not result.get("p2mp"):
            raise EmptyOutputError(cls.os.value.name, cls.command)
        return result
