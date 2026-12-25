"""Parse 'show vpc orphan-ports' on NX-OS."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

from ._fabric import insert, interface, table_rows

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_vpc_orphan_ports import (
        ShowVpcOrphanPortsResultWithNulls,
    )


class ShowVpcOrphanPortsResult(TypedDict):
    """Orphan ports by VLAN ID."""

    vlans: dict[VlanId, list[str]]


def _rows(output: str) -> Iterator[str]:
    """Join a port list only when a comma indicates another port follows."""
    pending = ""
    for line in table_rows(output, "VLAN Orphan Ports"):
        if pending and not line[0].isspace():
            raise ValueError(f"Unfinished orphan ports: {pending}")
        pending += line.strip()
        if not pending.endswith(","):
            yield pending
            pending = ""
    if pending:
        raise ValueError(f"Unfinished orphan ports: {pending}")


@register(OS.CISCO_NXOS, "show vpc orphan-ports")
class ShowVpcOrphanPortsParser(
    BaseParser[ShowVpcOrphanPortsResult, "ShowVpcOrphanPortsResultWithNulls"]
):
    """Parse 'show vpc orphan-ports' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPC, ParserTag.VLAN})

    @classmethod
    def parse(cls, output: str) -> ShowVpcOrphanPortsResult:
        """Expand each port in the comma-separated VLAN membership list."""
        vlans: dict[str, list[str]] = {}
        for line in _rows(output):
            match = re.fullmatch(r"\s*(\d+)\s+(.+)", line)
            if not match:
                raise ValueError(f"Invalid orphan ports: {line}")
            ports = [port.strip() for port in match[2].split(",")]
            if not all(INTERFACE_NAME_RE.fullmatch(port) for port in ports):
                raise ValueError(f"Invalid orphan port: {line}")
            insert(vlans, match[1], [interface(port) for port in ports], line)
        if not vlans:
            raise ValueError("No orphan ports")
        return ShowVpcOrphanPortsResult(vlans=vlans)
