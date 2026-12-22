"""Parse Cisco IOS-XR `show cdp neighbors`."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import DeviceId, LocalInterface, PortId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_cdp_neighbors import (
        ShowCdpNeighborsResultWithNulls,
    )


class CdpNeighbor(TypedDict):
    """Summary columns as displayed, including abbreviated platform."""

    hold_time: int
    capabilities: str
    platform: str


class ShowCdpNeighborsResult(TypedDict):
    """Neighbors by local port, advertised device ID, and remote port."""

    neighbors: dict[LocalInterface, dict[DeviceId, dict[PortId, CdpNeighbor]]]


@register(OS.CISCO_IOSXR, "show cdp neighbors")
class ShowCdpNeighborsParser(
    BaseParser[ShowCdpNeighborsResult, "ShowCdpNeighborsResultWithNulls"]
):
    """Read show cdp neighbors on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CDP})

    @classmethod
    def parse(cls, output: str) -> ShowCdpNeighborsResult:
        """Extract CDP neighbors data from the command output."""
        neighbors: dict[str, dict[str, dict[str, CdpNeighbor]]] = {}
        pending = ""
        for line in output.splitlines():
            # Long device IDs can be printed alone on the preceding line.
            if len(line.split()) == 1:
                pending = line.strip()
                continue
            row = re.fullmatch(
                r"\s*(?:(\S+)\s+)?(\S+)\s+(\d+)\s+((?:[RTBSHIr]\s+)*[RTBSHIr])\s+(.+?)\s+(\S+)\s*",
                line,
            )
            if not row:
                continue
            device = row[1] or pending
            if not device:
                msg = "Missing CDP device ID"
                raise ValueError(msg)
            pending = ""
            local = canonical_interface_name(row[2], os=OS.CISCO_IOSXR)
            remote = canonical_interface_name(row[6], os=OS.CISCO_IOSXR)
            ports = neighbors.setdefault(local, {}).setdefault(device, {})
            if remote in ports:
                msg = f"Duplicate CDP neighbor on {local}: {device} {remote}"
                raise ValueError(msg)
            ports[remote] = {
                "hold_time": int(row[3]),
                "capabilities": row[4],
                "platform": row[5],
            }
        if not neighbors:
            msg = "No CDP neighbors"
            raise ValueError(msg)
        return {"neighbors": neighbors}
