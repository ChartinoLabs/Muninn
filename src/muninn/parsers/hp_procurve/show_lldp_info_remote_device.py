"""Parse HP ProCurve 'show lldp info remote-device' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_procurve._procurve_fields import insert, lines, port, table
from muninn.parsers.hp_procurve._procurve_neighbors import ChassisId
from muninn.registry import register
from muninn.schema import LocalInterface, PortId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.hp_procurve.show_lldp_info_remote_device import (
        ShowLldpInfoRemoteDeviceResultWithNulls,
    )


class Neighbor(TypedDict):
    """Remote identifier and optional description and name."""

    port_id: str
    port_description: NotRequired[str]
    system_name: NotRequired[str]


class ShowLldpInfoRemoteDeviceResult(TypedDict):
    """LLDP neighbors by local port, chassis ID, and remote port ID."""

    neighbors: dict[LocalInterface, dict[ChassisId, dict[PortId, Neighbor]]]


@register(OS.HP_PROCURVE, "show lldp info remote-device")
class ShowLldpInfoRemoteDeviceParser(
    BaseParser[
        ShowLldpInfoRemoteDeviceResult, "ShowLldpInfoRemoteDeviceResultWithNulls"
    ]
):
    """Parse 'show lldp info remote-device'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP})

    @classmethod
    def parse(cls, output: str) -> ShowLldpInfoRemoteDeviceResult:
        """Read the output of 'show lldp info remote-device'."""
        rows = lines(output, cls.command, "LLDP Remote Devices Information")
        result = ShowLldpInfoRemoteDeviceResult(neighbors={})
        for row, cells in table(rows, "LocalPort | ChassisId PortId PortDescr SysName"):
            local, chassis, remote, description, system = cells
            if not populated(chassis):
                raise ValueError(f"Missing chassis ID: {row}")
            entry = Neighbor(
                port_id=canonical_interface_name(remote, os=OS.HP_PROCURVE)
            )
            if populated(description):
                entry["port_description"] = description
            if populated(system):
                entry["system_name"] = system
            ports = (
                result["neighbors"]
                .setdefault(port(local, row), {})
                .setdefault(chassis, {})
            )
            insert(ports, entry["port_id"], entry, row)
        return result
