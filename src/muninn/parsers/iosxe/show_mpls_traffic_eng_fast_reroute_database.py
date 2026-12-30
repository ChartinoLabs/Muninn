"""Parse IOS-XE show mpls traffic-eng fast-reroute database."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import InterfaceName, Prefix, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._mpls import MplsLines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_traffic_eng_fast_reroute_database import (
        ShowMplsTrafficEngFastRerouteDatabaseResultWithNulls,
    )


IncomingLabel = Annotated[str, SchemaDoc("Incoming MPLS label.")]


class Protection(TypedDict):
    """Outgoing and fast reroute forwarding information."""

    out_interface: NotRequired[str]
    out_label: NotRequired[str]
    frr_interface: NotRequired[str]
    frr_label: NotRequired[str]
    status: NotRequired[str]


class TunnelProtection(Protection):
    """Protection for a tunnel head end."""

    in_label: NotRequired[str]


class ShowMplsTrafficEngFastRerouteDatabaseResult(TypedDict):
    """Fast reroute protection by tunnel and prefix."""

    tunnel_head_ends: dict[InterfaceName, TunnelProtection]
    prefixes: NotRequired[
        dict[Prefix, dict[InterfaceName, dict[IncomingLabel, Protection]]]
    ]


_COLUMNS = r"\s+In-label\s+Out\s+intf/label\s+FRR intf/label\s+Status"
_RULE = r"-+(?:\s+-+)+"
_HEAD = rf"({INTERFACE_NAME})\s+([^\s:]+(?: [^\s:]+)?)"
_PREFIX = rf"({IPV4_PREFIX})\s+({INTERFACE_NAME})\s+(\d+)"
_FORWARDING = (
    rf"\s+({INTERFACE_NAME}:[^\s:]*(?: [^\s:]+)?)"
    rf"\s+({INTERFACE_NAME}:[^\s:]*)(?:\s+(.+))?"
)


def _pair(text: str, row: str) -> tuple[str, str] | None:
    if not has_value(text):
        return None
    if match := re.fullmatch(rf"({INTERFACE_NAME}):([^:]*?)", text):
        return canonical_interface_name(match[1], os=OS.CISCO_IOSXE), match[2]
    raise ValueError(f"Invalid forwarding columns: {row}")


def _protection(row: str, out: str, frr: str, status: str) -> Protection:
    entry = Protection()
    if pair := _pair(out, row):
        entry["out_interface"] = pair[0]
        if has_value(pair[1]):
            entry["out_label"] = pair[1]
    if pair := _pair(frr, row):
        entry["frr_interface"] = pair[0]
        if has_value(pair[1]):
            entry["frr_label"] = pair[1]
    if has_value(status):
        entry["status"] = status
    return entry


def _rows(
    lines: MplsLines, heading: str, pattern: str
) -> Iterator[tuple[re.Match[str], Protection]]:
    header = lines.take(heading + _COLUMNS)[0]
    lines.accept(_RULE)
    start, backup, end = (header.index(key) for key in ("Out ", "FRR ", "Status"))
    while lines.line and not lines.line.casefold().endswith("frr information:"):
        row = lines.take(r".+")[0]
        # Complete rows can overflow column widths. For a missing interface
        # use the column headings to tell which of the two pairs is present.
        if full := re.fullmatch(pattern + _FORWARDING, row):
            yield full, _protection(row, *full.groups("")[-3:])
        else:
            identifiers = re.fullmatch(pattern, row[:start].rstrip())
            if not identifiers or not row[start:].strip():
                raise ValueError(f"Invalid protected row: {row}")
            yield (
                identifiers,
                _protection(
                    row,
                    row[start:backup].strip(),
                    row[backup:end].strip(),
                    row[end:].strip(),
                ),
            )


def _empty_lsp_sections(lines: MplsLines) -> None:
    """Read the LSP sections, for which no capture shows any rows."""
    lines.take("P2P LSP midpoint frr information:")
    lines.take("LSP identifier" + _COLUMNS)
    lines.take(_RULE)
    lines.take("P2MP Sub-LSP FRR information:")
    lines.take(r"\*Sub-LSP identifier")
    lines.take(r"src_lspid\[subid\]->dst_tunid" + _COLUMNS)
    lines.take(_RULE)
    lines.take(r"\* Sub-LSP identifier format: .+")
    lines.take(r"Note: Sub-LSP identifier may be truncated\.")
    lines.take(r"Use 'detail' display for the complete key\.")
    lines.finish()


@register(OS.CISCO_IOSXE, "show mpls traffic-eng fast-reroute database")
class ShowMplsTrafficEngFastRerouteDatabaseParser(
    BaseParser[
        ShowMplsTrafficEngFastRerouteDatabaseResult,
        "ShowMplsTrafficEngFastRerouteDatabaseResultWithNulls",
    ]
):
    """Parse fast reroute protection for MPLS TE tunnels and prefixes."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsTrafficEngFastRerouteDatabaseResult:
        """Read fast reroute protection for MPLS TE tunnels and prefixes."""
        lines = MplsLines(output)
        sectioned = lines.accept("P2P Headend FRR information:")
        if not sectioned:
            lines.take("Tunnel head end item frr information:")
        result = ShowMplsTrafficEngFastRerouteDatabaseResult(tunnel_head_ends={})
        for head, protection in _rows(lines, "Protected tunnel", _HEAD):
            name = canonical_interface_name(head[1], os=OS.CISCO_IOSXE)
            if name in result["tunnel_head_ends"]:
                raise ValueError(f"Duplicate protected tunnel: {head[0]}")
            entry = TunnelProtection(**protection)
            if has_value(head[2]):
                entry["in_label"] = head[2]
            result["tunnel_head_ends"][name] = entry
        if sectioned:
            _empty_lsp_sections(lines)
            return result
        prefixes = result["prefixes"] = {}
        lines.take("Prefix item frr information:")
        for row, protection in _rows(lines, r"Prefix\s+Tunnel", _PREFIX):
            name = canonical_interface_name(row[2], os=OS.CISCO_IOSXE)
            labels = prefixes.setdefault(row[1], {}).setdefault(name, {})
            if row[3] in labels:
                raise ValueError(f"Duplicate protected prefix label: {row[0]}")
            labels[row[3]] = protection
        lines.take("LSP midpoint item frr information:")
        lines.take("LSP identifier" + _COLUMNS)
        lines.finish()
        return result
