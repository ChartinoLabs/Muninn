"""Parse HP ProCurve 'show cdp neighbors detail' output."""

from typing import TYPE_CHECKING, ClassVar, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.hp_procurve._procurve_fields import fields, insert, lines
from muninn.parsers.hp_procurve._procurve_neighbors import neighbors
from muninn.registry import register
from muninn.schema import DeviceId, LocalInterface, PortId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.hp_procurve.show_cdp_neighbors_detail import (
        ShowCdpNeighborsDetailResultWithNulls,
    )


class Neighbor(TypedDict, total=False):
    """CDP advertisement from one remote port."""

    device_port: Required[str]
    address_type: str
    address: str
    platform: str
    capability: str
    version: str


class ShowCdpNeighborsDetailResult(TypedDict):
    """CDP neighbors by local port, device ID, and remote port."""

    neighbors: dict[LocalInterface, dict[DeviceId, dict[PortId, Neighbor]]]


_LABELS = {
    "Device ID": "device_id",
    "Address Type": "address_type",
    "Address": "address",
    "Platform": "platform",
    "Capability": "capability",
    "Device Port": "device_port",
    "Version": "version",
}


@register(OS.HP_PROCURVE, "show cdp neighbors detail")
class ShowCdpNeighborsDetailParser(
    BaseParser[ShowCdpNeighborsDetailResult, "ShowCdpNeighborsDetailResultWithNulls"]
):
    """Parse 'show cdp neighbors detail'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CDP})

    @classmethod
    def parse(cls, output: str) -> ShowCdpNeighborsDetailResult:
        """Read the output of 'show cdp neighbors detail'."""
        rows = lines(output, cls.command, "CDP neighbors information")
        result = ShowCdpNeighborsDetailResult(neighbors={})
        for local, body in neighbors(rows, "Port"):
            data = fields(body, _LABELS)
            device = data.pop("device_id", None)
            remote = data.get("device_port")
            if not isinstance(device, str) or not isinstance(remote, str):
                raise ValueError(f"Incomplete CDP identity: {body}")
            entry = cast(Neighbor, data)
            entry["device_port"] = canonical_interface_name(remote, os=OS.HP_PROCURVE)
            ports = result["neighbors"].setdefault(local, {}).setdefault(device, {})
            insert(ports, entry["device_port"], entry, body[0])
        return result
