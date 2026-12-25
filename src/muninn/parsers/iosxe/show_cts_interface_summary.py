"""Parse IOS-XE show cts interface summary output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines, has_value, table_fields
from muninn.patterns import INTERFACE_NAME, SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cts_interface_summary import (
        ShowCtsInterfaceSummaryResultWithNulls,
    )


class Interface(TypedDict):
    """CTS interface summary row."""

    mode: NotRequired[str]
    ifc_state: NotRequired[str]
    dot1x_role: NotRequired[str]
    peer_id: NotRequired[str]
    ifc_cache: NotRequired[str]
    critical_authentication: NotRequired[str]


class ShowCtsInterfaceSummaryResult(TypedDict):
    """Summary by interface name."""

    interfaces: dict[InterfaceName, Interface]


def _row(lines: Lines, header: str) -> tuple[str, str]:
    row = lines.expect(rf"({INTERFACE_NAME})(.*)")
    name, tail = row.groups()
    width = header.index("Mode")
    if not tail:
        if len(name) < width or re.match(rf"{INTERFACE_NAME}(?:\s|$)", lines.next_line):
            raise ValueError(f"Incomplete interface row: {name}")
        tail = " " + lines.expect(r".+")[0]
    if not tail[0].isspace() and len(name) < width:
        raise ValueError(f"Invalid interface: {row[0]}")
    # Long names may touch the mode or occupy a line of their own.
    if not tail[0].isspace():
        tail = " " + tail
    return canonical_interface_name(name, os=OS.CISCO_IOSXE), name + tail


def _entry(row: str, header: str) -> Interface:
    values = table_fields(row, header)
    _, mode, state, role, peer, cache, critical = values
    # A peer ID can fill its field and touch the cache value. The final
    # column still starts in its usual position when the fields touch.
    peer_width = header.index("IFC-cache") - header.index("peer-id")
    if not cache and critical and len(peer) > peer_width:
        if row.endswith(f"{peer} {critical}"):
            # An overflowing ID pushes the cache right when the last field is blank.
            cache, critical = critical, ""
        else:
            peer, cache = peer[:peer_width], peer[peer_width:]
    entry = Interface()
    if has_value(mode):
        entry["mode"] = mode
    if has_value(state):
        entry["ifc_state"] = state
    if has_value(role):
        entry["dot1x_role"] = role
    if has_value(peer):
        entry["peer_id"] = peer
    if has_value(cache):
        entry["ifc_cache"] = cache
    if has_value(critical):
        entry["critical_authentication"] = critical
    return entry


@register(OS.CISCO_IOSXE, "show cts interface summary")
class ShowCtsInterfaceSummaryParser(
    BaseParser[ShowCtsInterfaceSummaryResult, "ShowCtsInterfaceSummaryResultWithNulls"]
):
    """Parse show cts interface summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCtsInterfaceSummaryResult:
        """Expand interface names and omit unreported peer information."""
        lines = Lines.cts(output, "show cts interface summary")
        lines.expect("CTS Interfaces")
        lines.expect(SEPARATOR_DASH)
        header = lines.expect(
            r"Interface\s+Mode\s+IFC-state\s+dot1x-role\s+peer-id\s+IFC-cache\s+Critical-Authentication"
        )
        lines.expect(SEPARATOR_DASH)
        interfaces: dict[str, Interface] = {}
        while lines.next_line:
            name, row = _row(lines, header[0])
            if name in interfaces:
                raise ValueError(f"Duplicate interface: {row}")
            interfaces[name] = _entry(row, header[0])
        if not interfaces:
            raise ValueError("Missing CTS interface summary rows")
        return ShowCtsInterfaceSummaryResult(interfaces=interfaces)
