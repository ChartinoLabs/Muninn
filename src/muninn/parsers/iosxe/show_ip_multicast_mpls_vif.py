"""Parse IOS-XE show ip multicast mpls vif."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._multicast import (
    CELL,
    aligned_row,
    content_lines,
    counter,
    table_rows,
    unset,
)
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_multicast_mpls_vif import (
        ShowIpMulticastMplsVifResultWithNulls,
    )


class Interface(TypedDict, total=False):
    """Multicast virtual interface and its MPLS forwarding table."""

    next_hop: str
    application: str
    ref_count: int
    table: str
    flags: str


class ShowIpMulticastMplsVifResult(TypedDict):
    """Virtual interfaces by VRF."""

    vrfs: dict[VrfName, dict[InterfaceName, Interface]]


_ROW = re.compile(rf"({INTERFACE_NAME})\s+({CELL})\s+({CELL})\s+({CELL})\s+({CELL})")


def _row(line: str, heading: str) -> tuple[str, str, str, str, str, str, str]:
    match = re.fullmatch(r"(.+?)\s+\(vrf (\S+)\)\s*(\S*)", line)
    if not match:
        raise ValueError(f"Invalid MPLS VIF: {line}")
    prefix, vrf, flags = match.groups()
    fields = _ROW.fullmatch(prefix)
    if not fields:
        offsets = [
            0,
            *(
                heading.index(label)
                for label in ("Next-hop", "Application", "Ref-Count", "Table")
            ),
        ]
        try:
            fields = _ROW.fullmatch(aligned_row(prefix, offsets))
        except ValueError as exc:
            raise ValueError(f"Invalid MPLS VIF: {line}") from exc
    if not fields:
        raise ValueError(f"Invalid MPLS VIF: {line}")
    return fields[1], fields[2], fields[3], fields[4], fields[5], vrf, flags


@register(OS.CISCO_IOSXE, "show ip multicast mpls vif")
class ShowIpMulticastMplsVifParser(
    BaseParser[ShowIpMulticastMplsVifResult, "ShowIpMulticastMplsVifResultWithNulls"]
):
    """Parse show ip multicast mpls vif."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.MPLS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpMulticastMplsVifResult:
        """Group the table rows by printed VRF name."""
        vrfs: dict[str, dict[str, Interface]] = {}
        heading = "Interface Next-hop Application Ref-Count Table / VRF name Flags"
        lines = content_lines(output, aligned=True)
        for line in table_rows(lines, heading, wrap_column="Flags"):
            name, hop, app, refs, table, vrf, flags = _row(line, lines[0])
            entry = Interface()
            if not unset(hop):
                entry["next_hop"] = hop
            if not unset(app):
                entry["application"] = app
            if (count := counter(refs, line)) is not None:
                entry["ref_count"] = count
            if not unset(table):
                entry["table"] = table
            if not unset(flags):
                entry["flags"] = flags
            add(
                vrfs.setdefault(vrf, {}),
                canonical_interface_name(name, os=OS.CISCO_IOSXE),
                entry,
                line,
            )
        return {"vrfs": vrfs}
