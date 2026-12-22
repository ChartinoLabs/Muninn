"""Parse Cisco Discovery Protocol neighbors on ISE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import DeviceId, LocalInterface, PortId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ise.show_cdp_neighbors import ShowCdpNeighborsResultWithNulls


class Neighbor(TypedDict):
    """Advertised platform and management addresses."""

    device_type: str
    address: NotRequired[str]
    ipv6_address: NotRequired[str]


class ShowCdpNeighborsResult(TypedDict):
    """Neighbors by local interface, remote device and remote port."""

    interfaces: dict[LocalInterface, dict[DeviceId, dict[PortId, Neighbor]]]


@register(OS.CISCO_ISE, "show cdp neighbors")
class ShowCdpNeighborsParser(
    BaseParser[ShowCdpNeighborsResult, "ShowCdpNeighborsResultWithNulls"]
):
    """Preserve multiple neighbors on the same local port."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CDP})

    @classmethod
    def parse(cls, output: str) -> ShowCdpNeighborsResult:
        """Read one block per adjacency without splitting IPv6 addresses."""
        result = ShowCdpNeighborsResult(interfaces={})
        for block in re.split(r"(?m)^\s*CDP Neighbor:\s*", output)[1:]:
            device, _, body = block.partition("\n")
            fields = {}
            for line in body.splitlines():
                label, _, value = line.partition(":")
                if value.strip():
                    fields[label.strip()] = value.strip()
            devices = result["interfaces"].setdefault(fields["Local Interface"], {})
            ports = devices.setdefault(device.strip(), {})
            neighbor = Neighbor(device_type=fields["Device Type"])
            if "Address" in fields:
                neighbor["address"] = fields["Address"]
            if "IPv6 Address" in fields:
                neighbor["ipv6_address"] = fields["IPv6 Address"]
            if fields["Port"] in ports:
                raise ValueError(f"Duplicate adjacency for {device}")
            ports[fields["Port"]] = neighbor
        if not result["interfaces"]:
            raise ValueError("No CDP neighbors")
        return result
