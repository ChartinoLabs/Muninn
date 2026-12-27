"""Parse Huawei VRP 'display lldp neighbor' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import (
    blocks,
    count,
    fields,
    insert,
    interface,
    lines,
    port_name,
    yes_no,
)
from muninn.registry import register
from muninn.schema import LocalInterface, SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_lldp_neighbor import (
        DisplayLldpNeighborResultWithNulls,
    )


NeighborIndex = Annotated[str, SchemaDoc("Neighbor index on this port.")]
DeviceNumber = Annotated[str, SchemaDoc("Device number in the neighbor report.")]
Oui = Annotated[str, SchemaDoc("Organizationally unique identifier.")]
Subtype = Annotated[str, SchemaDoc("Organizational TLV subtype.")]
TlvIndex = Annotated[str, SchemaDoc("Index within a TLV subtype.")]


class Device(TypedDict, total=False):
    """Hardware information in a numbered device block."""

    serial_number: str
    model_name: str


class Power(TypedDict, total=False):
    """Advertised power capabilities and allocations."""

    power_port_class: str
    pse_power_supported: bool
    pse_power_enabled: bool
    pse_pairs_control_ability: bool
    power_pairs: str
    port_power_classification: str
    power_type: str
    power_source: str
    power_priority: str
    pd_requested_power_w: float
    pse_allocated_power_w: float
    pd_requested_power_mode_a_w: float
    pd_requested_power_mode_b_w: float
    power_class_ext: str
    power_type_ext: str
    power_class: int
    power_typex: str
    pse_allocated_power_mode_a_w: float
    pse_allocated_power_mode_b_w: float
    pse_maximum_available_power_w: float
    pse_power_pairs_ext: str
    pse_power_pairsx: str
    pse_powering_status: str
    pse_autoclass_support: str
    pd_4pid: str
    pd_load: str
    pd_powered_status: str
    dual_signature_power_classx_mode_a: str
    dual_signature_power_classx_mode_b: str
    autoclass_completed: str
    autoclass_request: str
    power_down_request: str
    power_down_time_seconds: int
    power_down: str
    power_capability: str
    power_up_mode: str


class Med(TypedDict, total=False):
    """LLDP-MED inventory, media policy, power and location."""

    device_class: str
    hardware_rev: str
    firmware_rev: str
    software_rev: str
    serial_number: str
    manufacturer_name: str
    model_name: str
    asset_tracking_identifier: str
    media_policy_type: str
    unknown_policy: str
    vlan_tagged: bool
    media_policy_vlan_id: int
    media_policy_l2_priority: int
    media_policy_dscp: int
    power_type: str
    poe_pse_power_source: str
    port_pse_priority: str
    port_available_power_value: int
    location_format: str
    location_information: str


class Neighbor(TypedDict, total=False):
    """System and port details advertised by one neighbor."""

    chassis_type: str
    chassis_id: str
    port_id_type: str
    port_id_subtype: str
    port_id: str
    port_description: str
    system_name: str
    system_description: str
    system_capabilities_supported: str
    system_capabilities_enabled: str
    management_address_type: str
    management_address: str
    oid: str
    expired_time_seconds: int
    pvid: int
    ppvid: int
    port_and_protocol_vlan_supported: bool
    port_and_protocol_vlan_enabled: bool
    protocol_identity: str
    auto_negotiation_supported: bool
    auto_negotiation_enabled: bool
    link_aggregation_supported: bool
    link_aggregation_enabled: bool
    aggregation_port_id: str
    maximum_frame_size: int
    port_identity: str
    discovered_time: str
    eee_support: bool
    transmit_tw: int
    receive_tw: int
    fallback_receive_tw: int
    echo_transmit_tw: int
    echo_receive_tw: int
    network_card_id: str
    med_capability: str
    med_device_type: str
    speed: int | str
    duplex: str
    power: Power
    med: Med
    devices: dict[DeviceNumber, Device]
    vlan_names: dict[VlanId, str]
    organizational_tlvs: dict[Oui, dict[Subtype, dict[TlvIndex, str]]]


class Port(TypedDict):
    """Neighbor count and indexed neighbors on the local interface."""

    neighbor_count: int
    neighbors: dict[NeighborIndex, Neighbor]


class DisplayLldpNeighborResult(TypedDict):
    """LLDP interfaces, including those reporting zero neighbors."""

    interfaces: dict[LocalInterface, Port]


_LABELS = {
    "Chassis type": "chassis_type",
    "Chassis ID": "chassis_id",
    "Port ID type": "port_id_type",
    "Port ID subtype": "port_id_subtype",
    "Port ID": "port_id",
    "Port description": "port_description",
    "System name": "system_name",
    "System description": "system_description",
    "System capabilities supported": "system_capabilities_supported",
    "System capabilities enabled": "system_capabilities_enabled",
    "Management address type": "management_address_type",
    "Management address": "management_address",
    "Management address value": "management_address",
    "OID": "oid",
    "Expired time": "expired_time_seconds",
    "Port VLAN ID(PVID)": "pvid",
    "Port and Protocol VLAN ID(PPVID)": "ppvid",
    "Port and Protocol VLAN supported": "port_and_protocol_vlan_supported",
    "Port and Protocol VLAN enabled": "port_and_protocol_vlan_enabled",
    "Protocol identity": "protocol_identity",
    "Auto-negotiation supported": "auto_negotiation_supported",
    "Auto-negotiation enabled": "auto_negotiation_enabled",
    "Link aggregation supported": "link_aggregation_supported",
    "Link aggregation enabled": "link_aggregation_enabled",
    "Aggregation port ID": "aggregation_port_id",
    "Maximum frame Size": "maximum_frame_size",
    "Port Identity": "port_identity",
    "Discovered time": "discovered_time",
    "EEE support": "eee_support",
    "Transmit Tw": "transmit_tw",
    "Receive Tw": "receive_tw",
    "Fallback Receive Tw": "fallback_receive_tw",
    "Echo Transmit Tw": "echo_transmit_tw",
    "Echo Receive Tw": "echo_receive_tw",
    "Network Card ID": "network_card_id",
    "Med capability": "med_capability",
    "Med device type": "med_device_type",
}
_POWER = {
    "Power port class": "power_port_class",
    "PSE power supported": "pse_power_supported",
    "PSE power enabled": "pse_power_enabled",
    "PSE pairs control ability": "pse_pairs_control_ability",
    "Power pairs": "power_pairs",
    "Port power classification": "port_power_classification",
    "Power type": "power_type",
    "Power source": "power_source",
    "Power priority": "power_priority",
    "PD requested power value": "pd_requested_power_w",
    "PSE allocated power value": "pse_allocated_power_w",
    "PD requested power mode A value": "pd_requested_power_mode_a_w",
    "PD requested power mode B value": "pd_requested_power_mode_b_w",
    "Power class ext": "power_class_ext",
    "Power type ext": "power_type_ext",
    "Power class": "power_class",
    "Power typex": "power_typex",
    "PSE allocated power mode A value": "pse_allocated_power_mode_a_w",
    "PSE allocated power mode B value": "pse_allocated_power_mode_b_w",
    "PSE maximum available power": "pse_maximum_available_power_w",
    "PSE power pairs ext": "pse_power_pairs_ext",
    "PSE power pairsx": "pse_power_pairsx",
    "PSE powering status": "pse_powering_status",
    "PSE Autoclass support": "pse_autoclass_support",
    "PD 4PID": "pd_4pid",
    "PD Load": "pd_load",
    "PD powered status": "pd_powered_status",
    "Dual-signature power Classx mode A": "dual_signature_power_classx_mode_a",
    "Dual-signature power Classx mode B": "dual_signature_power_classx_mode_b",
    "Autoclass completed": "autoclass_completed",
    "Autoclass request": "autoclass_request",
    "Power down request": "power_down_request",
    "Power down time": "power_down_time_seconds",
    "Power down": "power_down",
    "Power capability": "power_capability",
    "Power-up mode": "power_up_mode",
}
_MED = {
    "Device class": "device_class",
    "HardwareRev": "hardware_rev",
    "FirmwareRev": "firmware_rev",
    "SoftwareRev": "software_rev",
    "SerialNum": "serial_number",
    "Manufacturer name": "manufacturer_name",
    "Model name": "model_name",
    "Asset tracking identifier": "asset_tracking_identifier",
    "Media policy type": "media_policy_type",
    "Unknown Policy": "unknown_policy",
    "VLAN tagged": "vlan_tagged",
    "Media policy VlanID": "media_policy_vlan_id",
    "Media policy L2 priority": "media_policy_l2_priority",
    "Media policy Dscp": "media_policy_dscp",
    "Power Type": "power_type",
    "PoE PSE power source": "poe_pse_power_source",
    "Port PSE Priority": "port_pse_priority",
    "Port Available power value": "port_available_power_value",
    "Location format": "location_format",
    "Location information": "location_information",
}
_BOOLEANS = {
    "port_and_protocol_vlan_supported",
    "port_and_protocol_vlan_enabled",
    "auto_negotiation_supported",
    "auto_negotiation_enabled",
    "link_aggregation_supported",
    "link_aggregation_enabled",
    "eee_support",
    "pse_power_supported",
    "pse_power_enabled",
    "pse_pairs_control_ability",
    "vlan_tagged",
}
_NUMBERS = {
    "expired_time_seconds",
    "pvid",
    "ppvid",
    "maximum_frame_size",
    "transmit_tw",
    "receive_tw",
    "fallback_receive_tw",
    "echo_transmit_tw",
    "echo_receive_tw",
    "power_class",
    "power_down_time_seconds",
    "media_policy_vlan_id",
    "media_policy_l2_priority",
    "media_policy_dscp",
    "port_available_power_value",
}
_PORT = re.compile(r"(\S+) has (\d+) neighbor(?:s|\(s\)):?")
_INDEX = re.compile(r"Neighbor index\s*:\s*(\d+)")
_TLV = "Unrecognized organizationally defined TLV"
_DESCRIPTION_LINES = (
    "Technical Support:",
    "Copyright ",
    "Compiled ",
    "VRP (R) software, ",
    "Huawei Versatile Routing Platform Software",
    "H3C ",
)


def _value(key: str, value: str, line: str) -> str | int | float | bool | None:
    if not populated(value) or value == "NA":
        return None
    if key in _BOOLEANS:
        return yes_no(value, line)
    if key.endswith("_w"):
        if not populated(re.sub(r"\([wW]\)$", "", value)):
            return None
        watts = re.fullmatch(r"(\d+(?:\.\d+)?)\([Ww]\)", value)
        if not watts:
            raise ValueError(f"Invalid power reading: {line}")
        return float(watts[1])
    if key in _NUMBERS:
        return count(value.removesuffix("(s)").removesuffix("s"), line)
    if key == "port_id":
        return interface(value)
    return value


def _add_field(entry: Neighbor, label: str, value: str, row: str) -> None:
    if label in _LABELS:
        target = cast(dict, entry)
        key = _LABELS[label]
    elif label in _POWER:
        target = cast(dict, entry.setdefault("power", {}))
        key = _POWER[label]
    elif label in _MED:
        target = cast(dict, entry.setdefault("med", {}))
        key = _MED[label]
    else:
        raise ValueError(f"Unknown LLDP field: {row}")
    parsed = _value(key, value, row)
    if parsed is not None:
        insert(target, key, parsed, row)


def _oper_mau(entry: Neighbor, value: str, row: str) -> None:
    match = re.fullmatch(r"speed\s*\(([^)]+)\)\s*/duplex\s*\(([^)]+)\)", value)
    if not match:
        raise ValueError(f"Invalid OperMau: {row}")
    speed, duplex = match.groups()
    if populated(speed):
        insert(
            cast(dict, entry), "speed", int(speed) if speed.isdecimal() else speed, row
        )
    if populated(duplex):
        insert(cast(dict, entry), "duplex", duplex, row)


def _details(entry: Neighbor, row: str) -> None:
    label, sep, value = row.partition(":")
    label = label.strip()
    value = value.strip()
    if not sep:
        raise ValueError(f"Invalid LLDP field: {row}")
    if label == "OperMau":
        if populated(value):
            _oper_mau(entry, value, row)
    elif vlan := re.fullmatch(r"VLAN name of VLAN\s+(\d+)", label):
        if populated(value):
            insert(entry.setdefault("vlan_names", {}), vlan[1], value, row)
    elif label != "VLAN name of VLAN" or populated(value):
        _add_field(entry, label, value, row)


def _tlvs(entry: Neighbor, rows: list[str]) -> None:
    for header, data in blocks(rows, re.compile(r"TLV OUI\s*:\s*(\S+)")):
        values = fields(
            data,
            {"TLV subtype": "subtype", "Index": "index", "TLV information": "info"},
        )
        if len(values) != 3:
            raise ValueError(f"Incomplete organizational TLV: {header[0]} {data}")
        subtypes = entry.setdefault("organizational_tlvs", {}).setdefault(header[1], {})
        indices = subtypes.setdefault(str(values["subtype"]), {})
        insert(indices, str(values["index"]), str(values["info"]), str(data))


def _neighbor(rows: list[str]) -> Neighbor:
    entry = Neighbor()
    i = 0
    while i < len(rows):
        row = rows[i]
        i += 1
        if row in ("MED Device information", "Ca type Ca value"):
            continue
        if row == _TLV:
            _tlvs(entry, rows[i:])
            break
        if device := re.fullmatch(r"Device (\d+) infomation:", row):
            labels = {
                "Device serial number": "serial_number",
                "Device model name": "model_name",
            }
            start = i
            while i < len(rows) and rows[i].partition(":")[0].strip() in labels:
                i += 1
            data = cast(Device, fields(rows[start:i], labels))
            insert(entry.setdefault("devices", {}), device[1], data, row)
            continue
        if row.startswith("System description"):
            while i < len(rows) and rows[i].startswith(_DESCRIPTION_LINES):
                row += "\n" + rows[i]
                i += 1
        _details(entry, row)
    if not entry:
        raise ValueError(f"Missing LLDP neighbor data: {rows}")
    return entry


@register(OS.HUAWEI_VRP, "display lldp neighbor")
class DisplayLldpNeighborParser(
    BaseParser[DisplayLldpNeighborResult, "DisplayLldpNeighborResultWithNulls"]
):
    """Parse 'display lldp neighbor'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP})

    @classmethod
    def parse(cls, output: str) -> DisplayLldpNeighborResult:
        """Parse the output of 'display lldp neighbor'."""
        result = DisplayLldpNeighborResult(interfaces={})
        for header, rows in blocks(lines(output), _PORT):
            port = Port(neighbor_count=int(header[2]), neighbors={})
            for index, data in blocks(rows, _INDEX):
                insert(port["neighbors"], index[1], _neighbor(data), index[0])
            if port["neighbor_count"] and not port["neighbors"]:
                raise ValueError(f"Missing neighbor: {header[0]}")
            insert(
                result["interfaces"], port_name(header[1], header[0]), port, header[0]
            )
        return result
