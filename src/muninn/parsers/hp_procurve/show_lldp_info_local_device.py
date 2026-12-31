"""Parse HP ProCurve 'show lldp info local-device' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_procurve._procurve_fields import (
    fields,
    insert,
    lines,
    port,
    split_at,
    table,
)
from muninn.parsers.hp_procurve._procurve_neighbors import (
    CAPABILITIES,
    capabilities,
    management,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.hp_procurve.show_lldp_info_local_device import (
        ShowLldpInfoLocalDeviceResultWithNulls,
    )


class LocalPort(TypedDict):
    """Local port advertisement."""

    port_type: NotRequired[str]
    port_id: str
    port_description: NotRequired[str]


class ShowLldpInfoLocalDeviceResult(TypedDict, total=False):
    """Local LLDP identity and port information."""

    chassis_type: str
    chassis_id: str
    system_name: str
    system_description: str
    system_capabilities_supported: list[str]
    system_capabilities_enabled: list[str]
    management_address_type: str
    management_address: str
    interfaces: Required[dict[InterfaceName, LocalPort]]


_LABELS = {
    "Chassis Type": "chassis_type",
    "Chassis Id": "chassis_id",
    "System Name": "system_name",
    "System Description": "system_description",
    **CAPABILITIES,
}


@register(OS.HP_PROCURVE, "show lldp info local-device")
class ShowLldpInfoLocalDeviceParser(
    BaseParser[ShowLldpInfoLocalDeviceResult, "ShowLldpInfoLocalDeviceResultWithNulls"]
):
    """Parse 'show lldp info local-device'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP})

    @classmethod
    def parse(cls, output: str) -> ShowLldpInfoLocalDeviceResult:
        """Read the output of 'show lldp info local-device'."""
        rows = lines(output, cls.command, "LLDP Local Device Information")
        identity, ports = split_at(rows, "LLDP Port Information")
        details, addresses = split_at(identity, r"Management Address\s*:")
        data = fields(details, _LABELS)
        capabilities(data)
        data.update(management(addresses[1:]))
        result = cast(ShowLldpInfoLocalDeviceResult, data)
        result["interfaces"] = {}
        for row, cells in table(ports[1:], "Port PortType PortId PortDesc"):
            name, kind, remote_id, description = cells
            if not populated(remote_id):
                raise ValueError(f"Missing port ID: {row}")
            entry = LocalPort(
                port_id=canonical_interface_name(remote_id, os=OS.HP_PROCURVE)
            )
            if populated(kind):
                entry["port_type"] = kind
            if populated(description):
                entry["port_description"] = description
            insert(result["interfaces"], port(name, row), entry, row)
        return result
