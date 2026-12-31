"""Parse Alcatel-Lucent AOS 'show lldp remote-system' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.alcatel_aos._aos_fields import (
    PORT,
    blocks,
    details,
    insert,
    lines,
    number,
    port,
    reported,
)
from muninn.registry import register
from muninn.schema import LocalInterface, PortId, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.alcatel_aos.show_lldp_remote_system import (
        ShowLldpRemoteSystemResultWithNulls,
    )


ChassisId = Annotated[str, SchemaDoc("Advertised LLDP chassis ID.")]


class Neighbor(TypedDict, total=False):
    """Remote system, port, and optional LLDP-MED information."""

    agent_type: str
    remote_id: str
    chassis_subtype: str
    port_subtype: str
    port_description: str
    system_name: str
    system_description: str
    capabilities_supported: str
    capabilities_enabled: str
    management_ip_address: str
    med_device_type: str
    med_capabilities: str
    med_extension_tlvs_present: str
    med_power_type: str
    med_power_source: str
    med_power_priority: str
    med_power_value_watts: float
    remote_port_mac_phy_autoneg: str
    mau_type: str
    remote_port_default_vlan: int
    vlan_id: int
    vlan_name: str
    protocol_vlan_id: int
    protocol_vlan_flags: int


class ShowLldpRemoteSystemResult(TypedDict):
    """Neighbors by local port, chassis ID, and remote port ID."""

    neighbors: dict[LocalInterface, dict[ChassisId, dict[PortId, Neighbor]]]


_LOCAL = re.compile(rf"Remote LLDP(?: (\S+))? Agents on Local (?:Slot/)?Port ({PORT}):")
_REMOTE = re.compile(r"Chassis (.+?), Port (.+):")
_FIELDS = {
    "Remote ID": "remote_id",
    "Chassis Subtype": "chassis_subtype",
    "Port Subtype": "port_subtype",
    "Port Description": "port_description",
    "System Name": "system_name",
    "System Description": "system_description",
    "Capabilities Supported": "capabilities_supported",
    "Capabilities Enabled": "capabilities_enabled",
    "Management IP Address": "management_ip_address",
    "MED Device Type": "med_device_type",
    "MED Capabilities": "med_capabilities",
    "MED Extension TLVs Present": "med_extension_tlvs_present",
    "MED Power Type": "med_power_type",
    "MED Power Source": "med_power_source",
    "MED Power Priority": "med_power_priority",
    "MED Power Value": "med_power_value_watts",
    "Remote port MAC/PHY AutoNeg": "remote_port_mac_phy_autoneg",
    "Mau Type": "mau_type",
    "Remote port default vlan": "remote_port_default_vlan",
    "Vlan ID": "vlan_id",
    "Vlan Name": "vlan_name",
    "Protocol vlan Id": "protocol_vlan_id",
}


def _join_description(rows: list[str]) -> list[str]:
    """Preserve line breaks within a multiline system description."""
    fields: list[str] = []
    for row in rows:
        if (
            fields
            and fields[-1].startswith("System Description")
            and not fields[-1].endswith(",")
            and "=" not in row
        ):
            fields[-1] += "\n" + row
        else:
            fields.append(row)
    return fields


def _protocol_vlan(entry: Neighbor) -> None:
    value = str(entry.pop("protocol_vlan_id"))
    match = re.fullmatch(r"(.+?)\s+\(Flags\s*=\s*(.+)\)", value)
    if not match:
        raise ValueError(f"Invalid Protocol vlan Id: {value}")
    if reported(match[1]):
        entry["protocol_vlan_id"] = number(match[1], f"Protocol vlan Id = {value}")
    if reported(match[2]):
        entry["protocol_vlan_flags"] = number(match[2], f"Protocol vlan Id = {value}")


def _neighbor(rows: list[str], agent: str | None) -> Neighbor:
    fields = details(
        _join_description(rows),
        _FIELDS,
        numbers=("remote_port_default_vlan", "vlan_id"),
        separator="=",
    )
    if not rows:
        raise ValueError("Missing LLDP neighbor details")
    entry = cast(Neighbor, fields)
    if agent:
        entry["agent_type"] = agent
    if "med_power_value_watts" in entry:
        value = str(entry.pop("med_power_value_watts"))
        watts = value.removesuffix("W").strip()
        if reported(watts):
            if watts == value or not re.fullmatch(r"\d+(?:\.\d+)?", watts):
                raise ValueError(f"Invalid MED Power Value: {value}")
            entry["med_power_value_watts"] = float(watts)
    if "protocol_vlan_id" in entry:
        _protocol_vlan(entry)
    return entry


@register(OS.ALCATEL_AOS, "show lldp remote-system")
class ShowLldpRemoteSystemParser(
    BaseParser[ShowLldpRemoteSystemResult, "ShowLldpRemoteSystemResultWithNulls"]
):
    """Parse 'show lldp remote-system'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP})

    @classmethod
    def parse(cls, output: str) -> ShowLldpRemoteSystemResult:
        """Parse the output of 'show lldp remote-system'."""
        result = ShowLldpRemoteSystemResult(neighbors={})
        for local, rows in blocks(lines(output, cls.command), _LOCAL):
            name = port(local[2], local[0])
            neighbors = result["neighbors"].setdefault(name, {})
            for remote, data in blocks(rows, _REMOTE):
                chassis, remote_id = remote.groups()
                if not reported(chassis) or not reported(remote_id):
                    raise ValueError(f"Missing LLDP identifier: {remote[0]}")
                remote_id = canonical_interface_name(remote_id, os=OS.ALCATEL_AOS)
                insert(
                    neighbors.setdefault(chassis, {}),
                    remote_id,
                    _neighbor(data, local[1]),
                    remote[0],
                )
        return result
