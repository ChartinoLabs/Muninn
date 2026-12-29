"""Parse Aruba AOS-CX 'show lldp neighbors-info detail' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines, populated
from muninn.parsers.aruba_aoscx._aoscx_fields import (
    blocks,
    boolean,
    field_rows,
    insert,
    interface,
    lines,
    measurement,
    number,
    quantity,
    split_at,
)
from muninn.registry import register
from muninn.schema import LocalInterface, PortId, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_aoscx.show_lldp_neighbors_info_detail import (
        ShowLldpNeighborsInfoDetailResultWithNulls,
    )


ChassisId = Annotated[str, SchemaDoc("Neighbor chassis ID.")]


class Power(TypedDict, total=False):
    """Neighbor PoE capabilities and power allocation."""

    information: str
    power_type: str
    power_priority: str
    power_source: str
    pd_requested_power_w: float
    pse_allocated_power_w: float
    power_supported: bool
    power_enabled: bool
    power_class: str
    power_paircontrol: bool
    pse_power_pairs: str
    pse_allocated_power_alt_a_w: float
    pd_requested_power_mode_a_w: float
    pse_allocated_power_alt_b_w: float
    pd_requested_power_mode_b_w: float
    power_at_pd_powered_interface_w: float
    powered_status: str
    power_class_pair_a: str
    power_class_pair_b: str
    powering_on_both_pd_modes: bool
    pd_load_electrically_isolated: bool
    pd_autoclass_request: bool
    power_down_request: bool
    pd_associated_tlv: str
    pd_requested_tlv_types: str


class MacPhy(TypedDict, total=False):
    """Advertised auto-negotiation and MAU data."""

    auto_neg_supported: bool
    auto_neg_enabled: bool
    auto_neg_advertised: list[str]
    mau_type: str


class Eee(TypedDict, total=False):
    """Energy-Efficient Ethernet timings."""

    information: str
    tx_wake_time_us: int
    rx_wake_time_us: int
    fallback_time_us: int
    tx_echo_time_us: int
    rx_echo_time_us: int


class Neighbor(TypedDict, total=False):
    """Identification, capabilities, and optional neighbor details."""

    system_name: str
    system_description: str
    management_address: str
    chassis_capabilities_available: list[str]
    chassis_capabilities_enabled: list[str]
    port_description: str
    port_vlan_id: int
    ttl: int
    poe: Power
    mac_phy: MacPhy
    eee: Eee


class Counts(TypedDict, total=False):
    """LLDP neighbor entry counters."""

    entries: int
    entries_deleted: int
    entries_dropped: int
    entries_aged_out: int


class Port(TypedDict):
    """Port counters and neighbors keyed by chassis and remote port."""

    counts: NotRequired[Counts]
    neighbors: dict[ChassisId, dict[PortId, Neighbor]]


class ShowLldpNeighborsInfoDetailResult(TypedDict):
    """LLDP totals and local port details."""

    totals: NotRequired[Counts]
    interfaces: dict[LocalInterface, Port]


_PORT = re.compile(r"Port\s*:\s*(\S+)")
_COUNTS = {
    "Neighbor Entries": "entries",
    "Neighbor Entries Deleted": "entries_deleted",
    "Neighbor Entries Dropped": "entries_dropped",
    "Neighbor Entries Aged-Out": "entries_aged_out",
}
_DETAILS = {
    "Neighbor Chassis-Name": "system_name",
    "Neighbor Chassis-Description": "system_description",
    "Neighbor System-Name": "system_name",
    "Neighbor System-Description": "system_description",
    "Neighbor Chassis-ID": "chassis_id",
    "Neighbor Management-Address": "management_address",
    "Chassis Capabilities Available": "chassis_capabilities_available",
    "Chassis Capabilities Enabled": "chassis_capabilities_enabled",
    "Neighbor Port-ID": "port_id",
    "Neighbor Port-Desc": "port_description",
    "Neighbor Port VLAN ID": "port_vlan_id",
    "TTL": "ttl",
}
_POWER = {
    "Neighbor PoE information": "information",
    "Neighbor Power Type": "power_type",
    "Neighbor Power Priority": "power_priority",
    "Neighbor Power Source": "power_source",
    "PD Requested Power Value": "pd_requested_power_w",
    "PSE Allocated Power Value": "pse_allocated_power_w",
    "Neighbor Power Supported": "power_supported",
    "Neighbor Power Enabled": "power_enabled",
    "Neighbor Power Class": "power_class",
    "Neighbor Power Paircontrol": "power_paircontrol",
    "PSE Power Pairs": "pse_power_pairs",
    "PSE Allocated Power Value Alt A": "pse_allocated_power_alt_a_w",
    "PD Requested Power Value Mode A": "pd_requested_power_mode_a_w",
    "PSE Allocated Power Value Alt B": "pse_allocated_power_alt_b_w",
    "PD Requested Power Value Mode B": "pd_requested_power_mode_b_w",
    "Power At PD Powered Interface": "power_at_pd_powered_interface_w",
    "Neighbor Powered Status": "powered_status",
    "Neighbor Power Class Pair A": "power_class_pair_a",
    "Neighbor Power Class Pair B": "power_class_pair_b",
    "Powering on both PD modes": "powering_on_both_pd_modes",
    "PD load electrically isolated": "pd_load_electrically_isolated",
    "Neighbor PD Autoclass Request": "pd_autoclass_request",
    "Neighbor Power Down Request": "power_down_request",
    "PD Associated TLV": "pd_associated_tlv",
    "PD Requested TLV types": "pd_requested_tlv_types",
}
_MAC_PHY = {
    "Neighbor Auto-neg Supported": "auto_neg_supported",
    "Neighbor Auto-Neg Enabled": "auto_neg_enabled",
    "Neighbor Auto-Neg Advertised": "auto_neg_advertised",
    "Neighbor MAU type": "mau_type",
}
_EEE = {
    "Neighbor EEE information": "information",
    "Neighbor TX Wake time": "tx_wake_time_us",
    "Neighbor RX Wake time": "rx_wake_time_us",
    "Neighbor Fallback time": "fallback_time_us",
    "Neighbor TX Echo time": "tx_echo_time_us",
    "Neighbor RX Echo time": "rx_echo_time_us",
}
_YES_NO = {
    "power_supported",
    "power_enabled",
    "power_paircontrol",
    "powering_on_both_pd_modes",
    "pd_load_electrically_isolated",
    "pd_autoclass_request",
    "power_down_request",
}


def _value(key: str, value: str, row: str) -> object:
    if key in _YES_NO:
        return boolean(value, row)
    if key in ("auto_neg_supported", "auto_neg_enabled"):
        return boolean(value, row, true_false=True)
    if key.endswith("_w"):
        return measurement(value, "W", row)
    if key.endswith("_us"):
        return quantity(value, " us", row)
    if key in ("ttl", "port_vlan_id") or key.startswith("entries"):
        return number(value, row)
    if key.startswith("chassis_capabilities_") or key == "auto_neg_advertised":
        return value.split(", ")
    return value


def _section(rows: list[str], labels: dict[str, str]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value, row in field_rows(rows, labels):
        converted = _value(key, value, row)
        if converted is not None:
            result[key] = converted
    return result


def _neighbor(rows: list[str]) -> tuple[str, str, Neighbor]:
    sections: dict[str, list[str]] = {
        "details": [],
        "poe": [],
        "mac_phy": [],
        "eee": [],
    }
    for row in rows:
        if row == "Neighbor Mac-Phy details":
            continue
        label = row.partition(":")[0].strip()
        if label in _POWER:
            sections["poe"].append(row)
        elif label in _MAC_PHY:
            sections["mac_phy"].append(row)
        elif label in _EEE:
            sections["eee"].append(row)
        else:
            sections["details"].append(row)
    data = _section(sections["details"], _DETAILS)
    if "chassis_id" not in data or "port_id" not in data:
        raise ValueError(f"Missing LLDP neighbor identifier: {rows}")
    for name, labels in (("poe", _POWER), ("mac_phy", _MAC_PHY), ("eee", _EEE)):
        if section := _section(sections[name], labels):
            data[name] = section
    return str(data.pop("chassis_id")), str(data.pop("port_id")), cast(Neighbor, data)


def _add_port(port: Port, rows: list[str]) -> None:
    counts, details = split_at(rows, re.compile(r"(?!Neighbor Entries\b).+"))
    if data := _section(counts, _COUNTS):
        if "counts" in port and port["counts"] != data:
            raise ValueError(f"Conflicting port counts: {counts}")
        port["counts"] = cast(Counts, data)
    chassis, remote, neighbor = _neighbor(details)
    insert(
        port["neighbors"].setdefault(chassis, {}),
        remote,
        neighbor,
        f"{chassis} port {remote}",
    )


@register(OS.ARUBA_AOSCX, "show lldp neighbor-info detail")
@register(OS.ARUBA_AOSCX, "show lldp neighbors-info detail")
class ShowLldpNeighborsInfoDetailParser(
    BaseParser[
        ShowLldpNeighborsInfoDetailResult, "ShowLldpNeighborsInfoDetailResultWithNulls"
    ]
):
    """Parse 'show lldp neighbors-info detail'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP, ParserTag.POE})

    @classmethod
    def parse(cls, output: str) -> ShowLldpNeighborsInfoDetailResult:
        """Read LLDP counters and the neighbors on each local port."""
        rows = lines(
            "\n".join(cli_lines(output, "show lldp neighbor-info detail")),
            "show lldp neighbors-info detail",
        )
        if rows[0] != "LLDP Neighbor Information":
            raise ValueError(f"Expected LLDP heading: {rows[0]}")
        totals, ports = split_at(rows[1:], _PORT)
        result = ShowLldpNeighborsInfoDetailResult(interfaces={})
        if counts := _section(totals, {"Total " + k: v for k, v in _COUNTS.items()}):
            result["totals"] = cast(Counts, counts)
        for match, group in blocks(ports, _PORT):
            if not populated(match[1]):
                raise ValueError(f"Missing local port: {match[0]}")
            port = result["interfaces"].setdefault(
                interface(match[1]), Port(neighbors={})
            )
            _add_port(port, group)
        return result
