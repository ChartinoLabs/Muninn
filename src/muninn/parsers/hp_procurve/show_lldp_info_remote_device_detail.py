"""Parse HP ProCurve 'show lldp info remote-device detail' output."""

import re
from typing import (
    TYPE_CHECKING,
    ClassVar,
    Required,
    TypedDict,
    cast,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_procurve._procurve_fields import fields, insert, lines
from muninn.parsers.hp_procurve._procurve_neighbors import (
    CAPABILITIES,
    ChassisId,
    capabilities,
    management,
    neighbors,
)
from muninn.registry import register
from muninn.schema import LocalInterface, PortId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.hp_procurve.show_lldp_info_remote_device_detail import (
        ShowLldpInfoRemoteDeviceDetailResultWithNulls,
    )


class Med(TypedDict, total=False):
    """Media endpoint discovery information."""

    endpoint_class: str
    poe_device_type: str
    power_requested_w: float
    power_source: str
    power_priority: str


class PoePlus(TypedDict, total=False):
    """PoE Plus power request and allocation."""

    poe_device_type: str
    power_source: str
    power_priority: str
    pd_requested_power_watts: float
    pse_allocated_power_watts: float


class Neighbor(TypedDict, total=False):
    """LLDP advertisement with optional management, MED, and PoE Plus sections."""

    chassis_type: str
    port_type: str
    port_id: Required[str]
    system_name: str
    system_description: str
    port_description: str
    pvid: int
    system_capabilities_supported: list[str]
    system_capabilities_enabled: list[str]
    management_address_type: str
    management_address: str
    med: Med
    poe_plus: PoePlus


class ShowLldpInfoRemoteDeviceDetailResult(TypedDict):
    """LLDP details by local port, chassis ID, and remote port ID."""

    neighbors: dict[LocalInterface, dict[ChassisId, dict[PortId, Neighbor]]]


_LABELS = {
    "ChassisType": "chassis_type",
    "ChassisId": "chassis_id",
    "PortType": "port_type",
    "PortId": "port_id",
    "SysName": "system_name",
    "System Descr": "system_description",
    "PortDescr": "port_description",
    "Pvid": "pvid",
    **CAPABILITIES,
}
_POWER = {
    "Poe Device Type": "poe_device_type",
    "Power Source": "power_source",
    "Power Priority": "power_priority",
}
_MED = {
    **_POWER,
    "EndpointClass": "endpoint_class",
    "Power Requested": "power_requested_w",
}
_POE = {
    **_POWER,
    "PD Requested Power Value": "pd_requested_power_watts",
    "PSE Allocated Power Value": "pse_allocated_power_watts",
}
_SECTIONS = {
    "Remote Management Address": "management",
    "MED Information Detail": "med",
    "Poe Plus Information Detail": "poe_plus",
}


def _power(rows: list[str], labels: dict[str, str]) -> dict[str, object]:
    data = fields(rows, labels)
    for key, value in list(data.items()):
        if key.endswith(("_w", "_watts")):
            match = re.fullmatch(r"(.+?)\s+(?:W|Watts)", str(value))
            if not match:
                raise ValueError(f"Invalid power value: {rows}")
            if not populated(match[1]):
                del data[key]
            elif re.fullmatch(r"\d+(?:\.\d+)?", match[1]):
                data[key] = float(match[1])
            else:
                raise ValueError(f"Invalid power value: {rows}")
    return data


def _details(rows: list[str]) -> dict[str, object]:
    sections: dict[str, list[str]] = {"identity": []}
    current = "identity"
    for row in rows:
        if section := _SECTIONS.get(row.strip()):
            insert(sections, section, [], row)
            current = section
        else:
            sections[current].append(row)
    data = fields(sections["identity"], _LABELS, numbers=("pvid",))
    capabilities(data)
    data.update(management(sections.get("management", [])))
    for key, labels in (("med", _MED), ("poe_plus", _POE)):
        if power := _power(sections.get(key, []), labels):
            data[key] = power
    return data


@register(OS.HP_PROCURVE, "show lldp info remote-device detail")
class ShowLldpInfoRemoteDeviceDetailParser(
    BaseParser[
        ShowLldpInfoRemoteDeviceDetailResult,
        "ShowLldpInfoRemoteDeviceDetailResultWithNulls",
    ]
):
    """Parse 'show lldp info remote-device detail'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP, ParserTag.POE})

    @classmethod
    def parse(cls, output: str) -> ShowLldpInfoRemoteDeviceDetailResult:
        """Read the output of 'show lldp info remote-device detail'."""
        rows = lines(output, cls.command, "LLDP Remote Device Information Detail")
        result = ShowLldpInfoRemoteDeviceDetailResult(neighbors={})
        for local, body in neighbors(rows, "Local Port"):
            data = _details(body)
            chassis = data.pop("chassis_id", None)
            remote = data.get("port_id")
            if not isinstance(chassis, str) or not isinstance(remote, str):
                raise ValueError(f"Incomplete LLDP identity: {body}")
            entry = cast(Neighbor, data)
            entry["port_id"] = canonical_interface_name(remote, os=OS.HP_PROCURVE)
            ports = result["neighbors"].setdefault(local, {}).setdefault(chassis, {})
            insert(ports, entry["port_id"], entry, body[0])
        return result
