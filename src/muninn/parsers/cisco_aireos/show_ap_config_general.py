"""Parse 'show ap config general <ap>' on Cisco AireOS."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import (
    ApName,
    Field,
    WlanId,
    assign,
    cells,
    dotted,
    indented,
    lines,
    match,
    number_or_text,
    present,
    put,
    quantity,
    sections,
    settings,
    table,
    true_false,
    yes_no,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_ap_config_general import (
        ShowApConfigGeneralResultWithNulls,
    )


class VlanMode(TypedDict, total=False):
    """FlexConnect native and WLAN-specific VLAN settings."""

    mode: str
    native_id: int
    wlans: dict[WlanId, str]


class CentralDhcp(TypedDict, total=False):
    """Central DHCP options for a WLAN."""

    profile_name: str
    central_dhcp: bool
    dns_override: bool
    nat_pat: bool
    type: str


class Visibility(TypedDict, total=False):
    """Flex AVC options for a WLAN."""

    profile_name: str
    inherit_level: str
    visibility: str
    flex_avc_profile: str


class BackupAuth(TypedDict, total=False):
    """Backup RADIUS server settings."""

    primary_radius_server: str
    secondary_radius_server: str


class AccessPoint(TypedDict, total=False):
    """AP configuration and operational details."""

    cisco_ap_identifier: str
    country_code: str
    regulatory_domain_allowed_by_country: str
    ap_country_code: str
    ap_regulatory_domain: str
    switch_port_number: int | str
    mac_address: str
    ip_address_configuration: str
    ip_address: str
    ip_netmask: str
    gateway_ip_address: str
    domain: str
    name_server: str
    nat_external_ip_address: str
    capwap_path_mtu: int
    dhcp_release_override: str
    telnet_state: str
    ssh_state: str
    cisco_ap_location: str
    cisco_ap_floor_label: str
    cisco_ap_group_name: str
    primary_cisco_switch_name: str
    primary_cisco_switch_ip_address: str
    secondary_cisco_switch_name: str
    secondary_cisco_switch_ip_address: str
    tertiary_cisco_switch_name: str
    tertiary_cisco_switch_ip_address: str
    administrative_state: str
    operation_state: str
    mirroring_mode: str
    ap_mode: str
    public_safety: str
    ap_submode: str
    ap_vlan_trunking: str
    ap_native_vlan_id: str
    remote_ap_debug: str
    logging_trap_severity_level: str
    logging_syslog_facility: str
    software_version: str
    boot_version: str
    mini_ios_version: str
    stats_reporting_period: int
    stats_collection_mode: str
    radio_core_mode: str
    slub_debug_mode: str
    led_state: str
    poe_pre_standard_switch: str
    poe_power_injector_mac_address: str
    power_type_mode: str
    number_of_slots: int
    ap_model: str
    ap_image: str
    ios_version: str
    reset_button: str
    ap_serial_number: str
    ap_certificate_type: str
    ap_lag_configuration_status: str
    lag_support_for_ap: bool
    native_vlan_inheritance: str
    flexconnect_group: str
    l2_acl_configuration: str
    ap_user_mode: str
    ap_user_name: str
    ap_dot1x_user_mode: str
    ap_dot1x_user_name: str
    cisco_ap_system_logging_host: str
    ap_up_time: str
    ap_lwapp_up_time: str
    join_date_and_time: str
    join_taken_time: str
    memory_type: str
    memory_size_kbytes: int
    cpu_type: str
    flash_type: str
    flash_size_kbytes: int
    gps_present: bool
    ethernet_vlan_tag: str
    ethernet_port_duplex: str
    ethernet_port_speed: str
    ap_link_latency: str
    ap_tcp_mss_adjust: str
    hotspot_venue_group: str
    hotspot_venue_type: str
    dns_server_ip: str
    rogue_detection: list[str]
    flexconnect_vlan_mode: VlanMode
    group_vlan_name_to_id_mappings: str
    flexconnect_local_split_acls: list[str]
    flexconnect_central_dhcp: dict[WlanId, CentralDhcp]
    flex_avc_visibility: dict[WlanId, Visibility]
    flexconnect_backup_auth_radius_servers: BackupAuth


class ShowApConfigGeneralResult(TypedDict):
    """General AP information keyed by name."""

    aps: dict[ApName, AccessPoint]


_LABELS: dict[str, Field] = {
    "Cisco AP Name": "name",
    "Cisco AP Identifier": "cisco_ap_identifier",
    "Country code": "country_code",
    "Regulatory Domain allowed by Country": "regulatory_domain_allowed_by_country",
    "AP Country code": "ap_country_code",
    "AP Regulatory Domain": "ap_regulatory_domain",
    "Switch Port Number": ("switch_port_number", number_or_text),
    "MAC Address": "mac_address",
    "IP Address Configuration": "ip_address_configuration",
    "IP Address": "ip_address",
    "IP NetMask": "ip_netmask",
    "Gateway IP Addr": "gateway_ip_address",
    "Domain": "domain",
    "Name Server": "name_server",
    "NAT External IP Address": "nat_external_ip_address",
    "CAPWAP Path MTU": ("capwap_path_mtu", int),
    "DHCP Release Override": "dhcp_release_override",
    "Telnet State": "telnet_state",
    "Ssh State": "ssh_state",
    "Cisco AP Location": "cisco_ap_location",
    "Cisco AP Floor Label": "cisco_ap_floor_label",
    "Cisco AP Group Name": "cisco_ap_group_name",
    "Primary Cisco Switch Name": "primary_cisco_switch_name",
    "Primary Cisco Switch IP Address": "primary_cisco_switch_ip_address",
    "Secondary Cisco Switch Name": "secondary_cisco_switch_name",
    "Secondary Cisco Switch IP Address": "secondary_cisco_switch_ip_address",
    "Tertiary Cisco Switch Name": "tertiary_cisco_switch_name",
    "Tertiary Cisco Switch IP Address": "tertiary_cisco_switch_ip_address",
    "Administrative State": "administrative_state",
    "Operation State": "operation_state",
    "Mirroring Mode": "mirroring_mode",
    "AP Mode": "ap_mode",
    "Public Safety": "public_safety",
    "AP SubMode": "ap_submode",
    "AP Vlan Trunking": "ap_vlan_trunking",
    "AP Native Vlan ID": "ap_native_vlan_id",
    "Remote AP Debug": "remote_ap_debug",
    "Logging trap severity level": "logging_trap_severity_level",
    "Logging syslog facility": "logging_syslog_facility",
    "S/W Version": "software_version",
    "Boot Version": "boot_version",
    "Mini IOS Version": "mini_ios_version",
    "Stats Reporting Period": ("stats_reporting_period", int),
    "Stats Collection Mode": "stats_collection_mode",
    "Radio Core Mode": "radio_core_mode",
    "Slub Debug Mode": "slub_debug_mode",
    "LED State": "led_state",
    "PoE Pre-Standard Switch": "poe_pre_standard_switch",
    "PoE Power Injector MAC Addr": "poe_power_injector_mac_address",
    "Power Type/Mode": "power_type_mode",
    "Number Of Slots": ("number_of_slots", int),
    "AP Model": "ap_model",
    "AP Image": "ap_image",
    "IOS Version": "ios_version",
    "Reset Button": "reset_button",
    "AP Serial Number": "ap_serial_number",
    "AP Certificate Type": "ap_certificate_type",
    "AP LAG Configuration Status": "ap_lag_configuration_status",
    "LAG Support for AP": ("lag_support_for_ap", yes_no),
    "Native Vlan Inheritance": "native_vlan_inheritance",
    "FlexConnect Group": "flexconnect_group",
    "L2Acl Configuration": "l2_acl_configuration",
    "AP User Mode": "ap_user_mode",
    "AP User Name": "ap_user_name",
    "AP Dot1x User Mode": "ap_dot1x_user_mode",
    "AP Dot1x User Name": "ap_dot1x_user_name",
    "Cisco AP system logging host": "cisco_ap_system_logging_host",
    "AP Up Time": "ap_up_time",
    "AP LWAPP Up Time": "ap_lwapp_up_time",
    "Join Date and Time": "join_date_and_time",
    "Join Taken Time": "join_taken_time",
    "Memory Type": "memory_type",
    "Memory Size": ("memory_size_kbytes", quantity("KBytes")),
    "CPU Type": "cpu_type",
    "Flash Type": "flash_type",
    "Flash Size": ("flash_size_kbytes", quantity("KBytes")),
    "GPS Present": ("gps_present", yes_no),
    "Ethernet Vlan Tag": "ethernet_vlan_tag",
    "Ethernet Port Duplex": "ethernet_port_duplex",
    "Ethernet Port Speed": "ethernet_port_speed",
    "AP Link Latency": "ap_link_latency",
    "AP TCP MSS Adjust": "ap_tcp_mss_adjust",
    "Hotspot Venue Group": "hotspot_venue_group",
    "Hotspot Venue Type": "hotspot_venue_type",
    "DNS server IP": "dns_server_ip",
}

_LOCAL = "FlexConnect Local-Split ACLs :"
_DHCP = "Flexconnect Central-Dhcp Values :"
_AVC = "Flex AVC visibility Configurations"
_RADIUS = "FlexConnect Backup Auth Radius Servers :"
_MAPPINGS = "Group VLAN Name to Id Mappings"
_EMPTY = {
    "FlexConnect VLAN ACL Mappings",
    "Group VLAN ACL Mappings",
    "AP-Specific FlexConnect Policy ACLs :",
}
_TABLES: dict[str, tuple[str, str, tuple[Field, ...]]] = {
    _DHCP: (
        "flexconnect_central_dhcp",
        "WLAN ID PROFILE NAME Central-Dhcp DNS Override Nat-Pat Type",
        (
            "profile_name",
            ("central_dhcp", true_false),
            ("dns_override", true_false),
            ("nat_pat", true_false),
            "type",
        ),
    ),
    _AVC: (
        "flex_avc_visibility",
        "WlanId PROFILE NAME Inherit-level Visibility Flex Avc-profile",
        ("profile_name", "inherit_level", "visibility", "flex_avc_profile"),
    ),
}


def _wlans(rows: list[str], title: str) -> dict:
    _, header, columns = _TABLES[title]
    suffix = r"\s+(\S+)" * (len(columns) - 1)
    wlans: dict = {}
    for row in table(rows, header):
        entry = match(r"(\d+)\s+(.+?)" + suffix, row, divider=rows[1])
        put(wlans, entry[1], cells(row, columns, entry.groups()[1:]), row)
    return wlans


def _vlan_mode(row: str, rows: list[str]) -> dict:
    result = settings([row], {"FlexConnect Vlan mode": "mode"})
    while rows and rows[0][0].isspace() and ".." in rows[0]:
        item = rows.pop(0)
        label, value = dotted(item)
        if label == "Native ID":
            assign(result, ("native_id", int), value, item)
        elif wlan := re.fullmatch(r"WLAN (\d+)", label):
            if present(value):
                put(result.setdefault("wlans", {}), wlan[1], value, item)
        else:
            raise ValueError(f"Unexpected VLAN mapping: {item}")
    return result


def _general(rows: list[str]) -> dict:
    fields = []
    result: dict = {}
    while rows:
        row = rows.pop(0)
        if row.strip() in _EMPTY:
            continue
        if row.strip() == _MAPPINGS:
            if rows and rows[0].strip().startswith("Template in "):
                put(result, "group_vlan_name_to_id_mappings", rows.pop(0).strip(), row)
        elif row.strip().startswith("FlexConnect Vlan mode"):
            put(result, "flexconnect_vlan_mode", _vlan_mode(row, rows), row)
        elif dotted(row)[0] == "Rogue Detection":
            # AireOS reports this setting in both the mode and latency groups.
            if present(value := dotted(row)[1]):
                result.setdefault("rogue_detection", []).append(value)
        else:
            fields.append(row)
    return settings(fields, _LABELS) | result


def _groups(rows: list[str]) -> dict[str, list[str]]:
    normalized = []
    for row in rows:
        if row.startswith(_AVC) and dotted(row) == (_AVC, ""):
            normalized.append(_AVC)
        else:
            normalized.append(row)
    groups = sections(normalized, {_LOCAL, _DHCP, _AVC, _RADIUS})
    # General fields resume directly after the last table if backup auth is absent.
    last = next(reversed(groups))
    if last in {_LOCAL, _DHCP, _AVC}:
        for index, row in enumerate(groups[last]):
            if ".." in row and dotted(row)[0] in _LABELS:
                groups[""].extend(groups[last][index:])
                del groups[last][index:]
                break
    return groups


def _access_point(groups: dict[str, list[str]]) -> dict:
    before = groups.pop("")
    result: dict = {}
    if _RADIUS in groups:
        servers, after = indented(groups.pop(_RADIUS))
        before.extend(after)
        if values := settings(
            servers,
            {
                "Primary Radius Server": "primary_radius_server",
                "Secondary Radius Server": "secondary_radius_server",
            },
        ):
            result["flexconnect_backup_auth_radius_servers"] = values
    if _LOCAL in groups:
        data = table(groups.pop(_LOCAL), "WLAN ID PROFILE NAME ACL TYPE", empty=True)
        if data:
            raise ValueError(f"Unexpected local ACL: {data[0]}")
        result["flexconnect_local_split_acls"] = []
    for title, rows in groups.items():
        key, _, _ = _TABLES[title]
        result[key] = _wlans(rows, title)
    result.update(_general(before))
    return result


@register(
    OS.CISCO_AIREOS,
    r"show ap config general (?P<ap>[^\s|]+)",
    doc_template="show ap config general <ap>",
)
class ShowApConfigGeneralParser(
    BaseParser[ShowApConfigGeneralResult, "ShowApConfigGeneralResultWithNulls"]
):
    """Parse 'show ap config general <ap>'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowApConfigGeneralResult:
        """Read the AP settings, FlexConnect tables, and runtime details."""
        entry = _access_point(_groups(lines(output)))
        name = entry.pop("name", None)
        if not name or not entry:
            raise ValueError("Missing Cisco AP name or details")
        return {"aps": {name: cast(AccessPoint, entry)}}
