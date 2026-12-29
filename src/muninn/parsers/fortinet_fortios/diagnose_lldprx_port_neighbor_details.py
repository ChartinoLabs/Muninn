"""Parse Fortinet FortiOS 'diagnose lldprx port neighbor details <port-name>' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.fortinet_fortios._fortios_fields import insert, lines, number
from muninn.registry import register
from muninn.schema import LocalInterface, PortId, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.fortinet_fortios.diagnose_lldprx_port_neighbor_details import (
        DiagnoseLldprxPortNeighborDetailsResultWithNulls,
    )


ChassisId = Annotated[str, SchemaDoc("LLDP chassis identifier.")]
EntryIndex = Annotated[str, SchemaDoc("Index printed in a numbered LLDP field label.")]


class Address(TypedDict, total=False):
    """Management address and associated interface."""

    type: int
    type_txt: str
    len: int
    addr: str
    addr_interface_type: int
    addr_interface_type_txt: str
    addr_interface_number: int


class VlanProtocol(TypedDict, total=False):
    """Protocol VLAN flags and ID."""

    flag: int
    flag_txt: str
    id: str


class VlanName(TypedDict, total=False):
    """VLAN name and reported length."""

    id: str
    len: int
    data: str


class Neighbor(TypedDict, total=False):
    """Fields advertised by one LLDP neighbor."""

    index: str
    port: str
    mac: str
    chassis_type: int
    chassis_type_txt: str
    port_id_type: int
    port_id_type_txt: str
    port_id_len: int
    ttl: int
    port_desc_len: int
    port_desc_data: str
    system_name_len: int
    system_name_data: str
    system_desc_len: int
    system_desc_data: str
    system_caps_available: str
    system_caps_available_txt: str
    system_caps_enabled: str
    system_caps_enabled_txt: str
    address_count: int
    addresses: dict[EntryIndex, Address]
    vlan_id: str
    vlan_protocol_count: int
    vlan_protocols: dict[EntryIndex, VlanProtocol]
    vlan_name_count: int
    vlan_names: dict[EntryIndex, VlanName]
    aggregation_status: int
    aggregation_status_txt: str
    aggregation_port: str
    mac_phy_auto: int
    mac_phy_auto_txt: str
    mac_phy_pmd: str
    mac_phy_pmd_txt: str
    mac_phy_mau: str
    mac_phy_mau_txt: str
    power_status: int
    power_status_txt: str
    power_pair: int
    power_class: int
    max_frame_size: int


class DiagnoseLldprxPortNeighborDetailsResult(TypedDict):
    """LLDP neighbors by local port, chassis ID and remote port ID."""

    interfaces: dict[LocalInterface, dict[ChassisId, dict[PortId, Neighbor]]]


_COLLECTIONS = {
    "address": ("addresses", Address),
    "vlan.protocol": ("vlan_protocols", VlanProtocol),
    "vlan.name": ("vlan_names", VlanName),
}
_FIELD = r"(\d+) ([\w.-]+):\s*(.*)"


def _records(output: str) -> dict[str, dict[str, str]]:
    records: dict[str, dict[str, str]] = {}
    description = None
    for row in lines(output):
        if field := re.fullmatch(_FIELD, row):
            index, key, value = field.groups()
            record = records.setdefault(index, {})
            insert(record, key, value, row)
            description = record if key == "system.desc.data" else None
        elif description is not None and not re.match(r"\d+\s", row):
            description["system.desc.data"] += "\n" + row
        else:
            raise ValueError(f"Malformed LLDP field: {row}")
    return records


def _field(entry: Neighbor, label: str, value: str) -> None:
    row = f"{label}: {value}"
    target = cast(dict, entry)
    schema: type = Neighbor
    if item := re.fullmatch(r"(address|vlan\.protocol|vlan\.name)\.(\d+)\.(.+)", label):
        collection, schema = _COLLECTIONS[item[1]]
        target = target.setdefault(collection, {}).setdefault(item[2], {})
        label = item[3]
    key = label.replace(".", "_").replace("-", "_")
    if key not in schema.__annotations__ or key in {
        "addresses",
        "vlan_protocols",
        "vlan_names",
        "index",
    }:
        raise ValueError(f"Unexpected LLDP field: {row}")
    if populated(value):
        insert(
            target,
            key,
            number(value, row) if schema.__annotations__[key] is int else value,
            row,
        )


@register(
    OS.FORTINET_FORTIOS,
    r"diagnose lldprx port neighbor details (?P<port_name>[^\s|]+)",
    doc_template="diagnose lldprx port neighbor details <port-name>",
)
class DiagnoseLldprxPortNeighborDetailsParser(
    BaseParser[
        DiagnoseLldprxPortNeighborDetailsResult,
        "DiagnoseLldprxPortNeighborDetailsResultWithNulls",
    ]
):
    """Parse 'diagnose lldprx port neighbor details <port-name>'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP})

    @classmethod
    def parse(cls, output: str) -> DiagnoseLldprxPortNeighborDetailsResult:
        """Read LLDP fields and multiline descriptions by local and remote port."""
        result = DiagnoseLldprxPortNeighborDetailsResult(interfaces={})
        for index, record in _records(output).items():
            local = record.pop("port.txt", "")
            chassis = record.pop("chassis.data", "")
            remote = record.pop("port.id.data", "")
            if not all(map(populated, (local, chassis, remote))):
                raise ValueError(f"Missing LLDP identifier in record {index}")
            entry = Neighbor(index=index)
            ports = result["interfaces"].setdefault(local, {}).setdefault(chassis, {})
            insert(ports, remote, entry, f"{index} port.id.data: {remote}")
            for label, value in record.items():
                _field(entry, label, value)
        if not result["interfaces"]:
            raise ValueError("Missing LLDP records")
        return result
