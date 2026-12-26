"""Parse IOS-XR show controllers HundredGigE all."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import Lines, check_new, fields, placeholder, without_prompt
from ._optics import LaneNumber
from ._system_tables import integers

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_controllers_hundredgige_all import (
        ShowControllersHundredGigEAllResultWithNulls,
    )


MacAddress = Annotated[str, SchemaDoc("Operational MAC address.")]
PacketType = Annotated[str, SchemaDoc("Packet type flags.")]
VendorSerial = Annotated[str, SchemaDoc("CPAK vendor serial number.")]
RegisterAddress = Annotated[str, SchemaDoc("Hexadecimal register address.")]
RegisterGroup = Annotated[str, SchemaDoc("CPAK register group name.")]
BankName = Annotated[str, SchemaDoc("SDS common register bank.")]
ControlName = Annotated[str, SchemaDoc("Module control or pin name.")]


class Optics(TypedDict, total=False):
    """Optical module identity."""

    vendor: str
    part_number: str
    serial_number: str


class MacInfo(TypedDict, total=False):
    """Interface addresses and filter state."""

    operational_address: str
    burnt_in_address: str
    unicast_filter: str
    multicast_mode: str


class OperationalValues(TypedDict, total=False):
    """Current Ethernet settings and BER monitoring."""

    speed: str
    duplex: str
    flowcontrol: str
    loopback: str
    mtu: int
    mru: int
    inter_packet_gap: str
    signal_degrade: str
    signal_fail: str


class OperationalData(TypedDict, total=False):
    """Port state and operating parameters."""

    admin_state: str
    oper_state: str
    led_state: str
    media_type: str
    optics: Optics
    mac_address: MacInfo
    autonegotiation: bool | str
    operational_values: OperationalValues


class CarrierDelay(TypedDict, total=False):
    """Carrier delays in each direction."""

    up_ms: int
    down_ms: int


class Configuration(TypedDict):
    """Configured values and explicitly reported fallback settings."""

    auto_negotiation: str
    carrier_delay: NotRequired[CarrierDelay]
    speed: str
    duplex: str
    flow_control: str
    ipg: str
    loopback: str
    mtu_bytes: NotRequired[int]
    ber_sd_threshold: str
    ber_sd_report: str
    ber_sf_threshold: str
    ber_sf_report: str
    ber_sf_signal_remote_failure: str


class DriverConstraints(TypedDict):
    """Driver limits and default settings."""

    min_mtu_bytes: int
    max_mtu_bytes: int
    max_speed: str
    interface_type: str
    management_interface: str
    promiscuous_mode: str
    default_carrier_delay_auto_neg_on: CarrierDelay
    default_carrier_delay_auto_neg_off: CarrierDelay
    allowed_config_mask: str
    sd_min: str
    sd_max: str
    sd_default: str
    sf_min: str
    sf_max: str
    sf_default: str


class ManagementInfo(TypedDict):
    """Configuration, driver state, and state machine information."""

    port_number: int
    bay_number: int
    interface_handle: str
    config: Configuration
    driver_constraints: DriverConstraints
    cached_mtu_bytes: int
    cached_burnt_in_mac_address: str
    operational_carrier_delay: CarrierDelay
    bundle_membership: str
    satellite_uplink_settings: str
    port_fsm_state: str
    complete_fsm_state: list[str]
    idb_interface_state: list[str]
    unicast_mac_addresses: int
    multicast_mac_addresses: int


class UidbEntry(TypedDict):
    """Result for a VLAN pair and packet type."""

    uidb: int
    result_flags: str


class MacState(TypedDict):
    """MAC state and packet classification by outer and inner VLAN."""

    burnt_in_address: str
    admin_state: str
    oper_state: str
    hsrp_vrrp_mac_addresses: int
    vlan_ethertype: str
    qinq_ethertype: str
    mtp_ethertype: str
    vlan_uidb_entries: int
    vlans: dict[VlanId, dict[VlanId, dict[PacketType, UidbEntry]]]


class Plim(TypedDict):
    """Physical layer interface module and transceiver data."""

    type: str
    ports: int
    hw_init: str
    ctx_version: str
    port: int
    t100_instance: int
    otn_cfg: int
    t100_otn: int
    cpak_init_flag: str
    cpak_pending_oir_count: int
    optics_info_valid: int
    optics_type: str
    xcvr_type: str
    xcvr_str: str
    max_cpak_power_class: int
    max_cpak_power_consumption_mw: int


class PcsStatus(TypedDict, total=False):
    """Link status, BER readings, and alarms."""

    rx_link_status: str
    rx_link: str
    sync_header_error_count: int
    bip_count: int
    bip_1_second_count: int
    ber: str
    sd_ber_alarm: str
    sf_ber_alarm: str


class BipCounters(TypedDict, total=False):
    """Lane BIP errors per sublane."""

    even: int
    odd: int


class Pcs(TypedDict):
    """Physical coding sublayer state, lane mapping, and error counts."""

    previous: NotRequired[PcsStatus]
    current: PcsStatus
    rx_sync_header_lock: dict[LaneNumber, str]
    rx_pcs_lane: dict[LaneNumber, int]
    bip_errors: dict[LaneNumber, BipCounters]
    total_bip_errors: int
    total_sync_header_errors: int
    total_bad_64_66_codes: int


class AlarmStatus(TypedDict):
    """PMA/PMD link state, capabilities, and any fault indications."""

    rx_link: str
    abilities: NotRequired[list[str]]
    faults: NotRequired[list[str]]


class Power(TypedDict, total=False):
    """Transmit and receive power in both printed units."""

    tx_power_mw: float
    tx_power_dbm: float
    rx_power_mw: float
    rx_power_dbm: float


class Cpak(TypedDict):
    """Module identity, timing limits, controls, and analog readings."""

    quack_check: str
    module_identifier: str
    ethernet_application_code: str
    module_state: str
    power_class: int
    maximum_power_consumption_mw: int
    vendor_name: str
    vendor_part_number: str
    vendor_oui: str
    date_code: str
    msa_hardware_version: str
    msa_mdio_version: str
    vendor_hardware_version: str
    vendor_firmware_version: str
    udi_compliant: str
    cisco_pid: str
    cisco_vid: str
    cisco_vendor_name: str
    cisco_part_number: str
    cisco_revision: str
    cisco_serial_number: str
    network_lanes: int
    host_lanes: int
    max_high_power_up_seconds: int
    max_high_power_down_seconds: int
    max_tx_turn_on_seconds: int
    max_tx_turn_off_ms: int
    controls_asserted: dict[ControlName, str]
    power_supply_voltage_v: NotRequired[float]
    temperature_c: NotRequired[float]
    lanes: NotRequired[dict[LaneNumber, Power]]
    total_power: NotRequired[Power]


class Diagnostics(TypedDict):
    """PCS and PMA/PMD diagnostics followed by the identified CPAK module."""

    pcs: Pcs
    previous_alarm_status: NotRequired[AlarmStatus]
    current_alarm_status: AlarmStatus
    cpak: Cpak


class Register(TypedDict):
    """Named controller register."""

    name: str
    value: str


class Registers(TypedDict):
    """OTN common, port, and transceiver registers."""

    otn_controller: int
    top_mpif: dict[RegisterAddress, Register]
    sds_common: dict[BankName, dict[RegisterAddress, Register]]
    ilkn_core: dict[RegisterAddress, Register]
    port: int
    sds_common_line: dict[RegisterAddress, Register]
    cpak: dict[RegisterGroup, dict[RegisterAddress, str]]


class ShowControllersHundredGigEAllResult(TypedDict):
    """Successive controller reports with independent identifier scopes."""

    interfaces: dict[InterfaceName, OperationalData]
    management: NotRequired[dict[InterfaceName, ManagementInfo]]
    mac_states: NotRequired[dict[MacAddress, MacState]]
    plim: NotRequired[list[Plim]]
    diagnostics: NotRequired[dict[VendorSerial, Diagnostics]]
    xgxs: NotRequired[list[str]]
    registers: NotRequired[list[Registers]]


def _value(lines: Lines, label: str) -> str:
    return lines.require(rf"{re.escape(label)}\s*:\s*(.+)")[1]


def _number(lines: Lines, label: str, unit: str = "") -> int:
    return int(lines.require(rf"{re.escape(label)}\s*:\s*(\d+){unit}")[1])


_STATES = (
    r"Administrative state:\s+(?P<admin_state>.+)",
    r"Operational state:\s+(?P<oper_state>.+)",
    r"LED state:\s+(?P<led_state>.+)",
)
_OPTICS = (
    r"Vendor:\s+(?P<vendor>.+)",
    r"Part number:\s+(?P<part_number>.+)",
    r"Serial number:\s+(?P<serial_number>.+)",
)
_VALUES = (
    r"Speed:\s+(?P<speed>.+)",
    r"Duplex:\s+(?P<duplex>.+)",
    r"Loopback:\s+(?P<loopback>.+)",
    r"MTU:\s+(?P<n_mtu>\S+)",
    r"MRU:\s+(?P<n_mru>\S+)",
    r"Inter-packet gap:\s+(?P<inter_packet_gap>.+)",
)


def _operational_values(lines: Lines) -> OperationalValues:
    values = OperationalValues()
    while lines.line and lines.indent:
        if lines.take("BER monitoring:"):
            signals = (
                r"Signal Degrade:\s+(?P<signal_degrade>.+)",
                r"Signal Fail:\s+(?P<signal_fail>.+)",
            )
            while fields(values, lines.line, signals):
                lines.require(".+")
            break
        row = lines.require(".+")[0]
        if flow := re.fullmatch(r"Flowcontrol:\s+(.+)", row):
            # None is an explicit mode in this column.
            check_new(values, "flowcontrol", row)
            if flow[1] == "None" or not placeholder(flow[1]):
                values["flowcontrol"] = flow[1]
        elif not fields(values, row, _VALUES):
            raise ValueError(row)
    return values


def _phy(lines: Lines, data: OperationalData) -> None:
    if fields(data, lines.line, (r"Media type:\s+(?P<media_type>.+)",)):
        lines.require(".+")
    if lines.take("Optics:"):
        optics = Optics()
        while fields(optics, lines.line, _OPTICS):
            lines.require(".+")
        if optics:
            data["optics"] = optics


def _mac_info(lines: Lines, data: OperationalData) -> None:
    mac = MacInfo()
    patterns = (
        r"Operational address:\s+(?P<operational_address>.+)",
        r"Burnt-in address:\s+(?P<burnt_in_address>.+)",
        r"(?P<unicast_filter>No unicast addresses in filter)",
        r"Operating in (?P<multicast_mode>.+) mode",
    )
    while fields(mac, lines.line, patterns):
        lines.require(".+")
    if mac:
        data["mac_address"] = mac


def _operational(lines: Lines) -> OperationalData:
    lines.require("State:")
    data = OperationalData()
    while fields(data, lines.line, _STATES):
        lines.require(".+")
    if not data:
        raise ValueError(lines.line or "Missing controller state")
    if lines.take("Phy:"):
        _phy(lines, data)
    if lines.take("MAC address information:"):
        _mac_info(lines, data)
    if auto := lines.take(r"Autonegotiation (.+)\."):
        if not placeholder(auto[1]):
            data["autonegotiation"] = {"disabled": False, "enabled": True}.get(
                auto[1], auto[1]
            )
    if lines.take("Operational values:"):
        if values := _operational_values(lines):
            data["operational_values"] = values
    return data


def _delay(lines: Lines) -> CarrierDelay:
    delay = CarrierDelay()
    for direction in ("up", "down"):
        row = lines.require(
            rf"Carrier delay \({direction}\): (?:(\S+) ms|Not configured)"
        )
        if row[1]:
            cast(dict[str, int], delay).update(
                integers(row[0], **{direction + "_ms": row[1]})
            )
    return delay


def _config(lines: Lines) -> Configuration:
    lines.require("Config:")
    auto = _value(lines, "Auto-negotiation")
    delay = _delay(lines)
    speed = _value(lines, "Speed")
    duplex = _value(lines, "Duplex")
    flow = _value(lines, "Flow Control")
    gap = _value(lines, "IPG")
    loop = _value(lines, "Loopback")
    mtu = lines.require(r"MTU: (?:(\S+) bytes|Not configured)")
    lines.require("Bandwidth: Not configured")
    config = Configuration(
        auto_negotiation=auto,
        speed=speed,
        duplex=duplex,
        flow_control=flow,
        ipg=gap,
        loopback=loop,
        ber_sd_threshold=_value(lines, "BER-SD Threshold"),
        ber_sd_report=_value(lines, "BER-SD Report"),
        ber_sf_threshold=_value(lines, "BER-SF Threshold"),
        ber_sf_report=_value(lines, "BER-SF Report"),
        ber_sf_signal_remote_failure=_value(lines, "BER-SF Signal Remote Failure"),
    )
    if delay:
        config["carrier_delay"] = delay
    if mtu[1]:
        cast(dict[str, object], config).update(integers(mtu[0], mtu_bytes=mtu[1]))
    return config


def _default_delay(lines: Lines, mode: str) -> CarrierDelay:
    return CarrierDelay(
        up_ms=_number(lines, f"Default carrier delay up (auto-neg {mode})", " ms"),
        down_ms=_number(lines, f"Default carrier delay down (auto-neg {mode})", " ms"),
    )


def _driver(lines: Lines) -> DriverConstraints:
    lines.require("Driver constraints:")
    minimum = _number(lines, "Min MTU", " bytes")
    maximum = _number(lines, "Max MTU", " bytes")
    speed = _value(lines, "Max speed")
    kind = _value(lines, "Interface type")
    management = _value(lines, "Management interface")
    promiscuous = _value(lines, "Promiscuous mode")
    on = _default_delay(lines, "on")
    off = _default_delay(lines, "off")
    mask = _value(lines, "Allowed config mask")
    lines.require("BER:")
    bounds = r" \(min - max\): \((\S+) - (\S+)\)"
    sd = lines.require("SD" + bounds)
    default = _value(lines, "SD default")
    sf = lines.require("SF" + bounds)
    return DriverConstraints(
        min_mtu_bytes=minimum,
        max_mtu_bytes=maximum,
        max_speed=speed,
        interface_type=kind,
        management_interface=management,
        promiscuous_mode=promiscuous,
        default_carrier_delay_auto_neg_on=on,
        default_carrier_delay_auto_neg_off=off,
        allowed_config_mask=mask,
        sd_min=sd[1],
        sd_max=sd[2],
        sd_default=default,
        sf_min=sf[1],
        sf_max=sf[2],
        sf_default=_value(lines, "SF default"),
    )


def _management(lines: Lines) -> ManagementInfo:
    port = _number(lines, "Port number")
    bay = _number(lines, "Bay number")
    handle = _value(lines, "Interface handle")
    config = _config(lines)
    driver = _driver(lines)
    lines.require("Cached driver state:")
    mtu = _number(lines, "MTU", " bytes")
    mac = _value(lines, "Burnt-in MAC address")
    lines.require("Operational carrier delay:")
    delay = _delay(lines)
    bundle = lines.require(r".+ member of a bundle interface\.")[0]
    lines.require("Satellite uplink settings:")
    uplink = lines.require(r".+ satellite uplink \(ICL\) mode\.")[0]
    lines.require("Port FSM state:")
    fsm = lines.require("Port is .+")[0]
    lines.require("Complete FSM state:")
    states = [
        lines.require(s + " .+")[0]
        for s in (
            "Admin",
            "Client admin",
            "Client admin tx",
            "Port",
            "Port tx",
            "Hardware link",
        )
    ]
    lines.require("IDB interface state information:")
    idb = [
        lines.require("IDB " + s + " .+")[0]
        for s in ("client admin", "client tx admin", "error disable")
    ]
    return ManagementInfo(
        port_number=port,
        bay_number=bay,
        interface_handle=handle,
        config=config,
        driver_constraints=driver,
        cached_mtu_bytes=mtu,
        cached_burnt_in_mac_address=mac,
        operational_carrier_delay=delay,
        bundle_membership=bundle,
        satellite_uplink_settings=uplink,
        port_fsm_state=fsm,
        complete_fsm_state=states,
        idb_interface_state=idb,
        unicast_mac_addresses=int(lines.require(r"(\d+) Unicast MAC Addresses:")[1]),
        multicast_mac_addresses=int(
            lines.require(r"(\d+) Multicast MAC Addresses:")[1]
        ),
    )


def _mac_state(lines: Lines) -> MacState:
    entry = MacState(
        burnt_in_address=_value(lines, "Burnt-in address"),
        admin_state=_value(lines, "Administrative state"),
        oper_state=_value(lines, "Operational state"),
        hsrp_vrrp_mac_addresses=int(lines.require(r"(\d+) HSRP/VRRP MAC addresses")[1]),
        vlan_ethertype=_value(lines, "VLAN Ethertype"),
        qinq_ethertype=_value(lines, "QinQ Ethertype"),
        mtp_ethertype=lines.require(r"MTP\s+Ethertype: (\S+)")[1],
        vlan_uidb_entries=int(lines.require(r"(\d+) VLAN UIDB entries")[1]),
        vlans={},
    )
    if not entry["vlan_uidb_entries"] and not lines.line.startswith("VLAN1"):
        return entry
    lines.require(r"VLAN1\s+VLAN2\s+Packet Type Flags\s+UIDB Result Flags")
    for _ in range(entry["vlan_uidb_entries"]):
        row = lines.require(r"(\d+)\s+(\d+)\s+(\S+)\s+(\d+)\s+(.+)")
        packets = entry["vlans"].setdefault(row[1], {}).setdefault(row[2], {})
        check_new(packets, row[3], row[0])
        packets[row[3]] = UidbEntry(uidb=int(row[4]), result_flags=row[5])
    return entry


def _plim(lines: Lines) -> Plim:
    heading = lines.require(r"PLIM type (\S+) ports=(\d+)")
    mem = lines.require(r"PLIM shared mem: hw_init (\S+) ctx version (\S+)")
    port = lines.require(r"Port (\d+) t100 inst (\d+) otn_cfg (\d+) t100 otn (\d+)")
    return Plim(
        type=heading[1],
        ports=int(heading[2]),
        hw_init=mem[1],
        ctx_version=mem[2],
        port=int(port[1]),
        t100_instance=int(port[2]),
        otn_cfg=int(port[3]),
        t100_otn=int(port[4]),
        cpak_init_flag=lines.require(r"cpak init flag (\S+)")[1],
        cpak_pending_oir_count=int(lines.require(r"cpak pending oir count (\d+)")[1]),
        optics_info_valid=int(lines.require(r"optics info valid (\d+)")[1]),
        optics_type=lines.require(r"optics type (\S+)")[1],
        xcvr_type=lines.require(r"xcvr\s+type (\S+)")[1],
        xcvr_str=lines.require(r"xcvr\s+str (.+)")[1],
        max_cpak_power_class=_number(lines, "Maximum CPAK power class supported"),
        max_cpak_power_consumption_mw=_number(
            lines, "Maximum CPAK power consumption supported", " mW"
        ),
    )


def _pcs_status(lines: Lines, tense: str) -> PcsStatus:
    patterns = (
        rf"PCS Rx Link Status {tense} (?P<rx_link_status>.+)",
        rf"PCS Rx Link {tense} (?P<rx_link>.+)",
        r"PCS BER \(Sync Header Error\) Counts:\s+(?P<n_sync_header_error_count>\S+)",
        r"PCS BER \(BIP\) Counts:\s+(?P<n_bip_count>\S+)",
        r"PCS BER \(BIP\) 1 second count: (?P<n_bip_1_second_count>\S+)"
        r" \(BER (?P<ber>.+)\)",
        rf"PCS SD-BER Alarm {tense} (?P<sd_ber_alarm>.+)",
        rf"PCS SF-BER Alarm {tense} (?P<sf_ber_alarm>.+)",
    )
    status = PcsStatus()
    while fields(status, lines.line, patterns):
        lines.require(".+")
    if not status:
        raise ValueError(lines.line or "Missing PCS status")
    return status


def _pcs(lines: Lines) -> Pcs:
    previous = _pcs_status(lines, "was") if lines.take("Previous PCS Status:") else None
    lines.require("Current PCS Status:")
    current = _pcs_status(lines, "is")
    lines.require("PCS detailed information:")
    lines.require("RX Service Interface Lane Sync Header Lock Status:")
    locks: dict[str, str] = {}
    while row := lines.take(r"Lane (\d+)\s*:\s*(.+)"):
        check_new(locks, row[1], row[0])
        locks[row[1]] = row[2]
    if not locks:
        raise ValueError(lines.line or "Missing lane locks")
    lines.require("Mapping of Service Interface Lane and RX PCS Lane:")
    mapping: dict[str, int] = {}
    while row := lines.take(r"Rx Service Interface Lane (\d+)\s+= PCS Lane (\d+)"):
        check_new(mapping, row[1], row[0])
        mapping[row[1]] = int(row[2])
    if not mapping:
        raise ValueError(lines.line or "Missing lane mapping")
    errors = _bip_counters(lines)
    pcs = Pcs(
        current=current,
        rx_sync_header_lock=locks,
        rx_pcs_lane=mapping,
        bip_errors=errors,
        total_bip_errors=_number(lines, "Total PCS Lane BIP Error Count"),
        total_sync_header_errors=_number(
            lines, "Total PCS Lane Sync Header Error Count"
        ),
        total_bad_64_66_codes=_number(lines, "Total PCS Lane Bad 64/66 Code Count"),
    )

    if previous:
        pcs["previous"] = previous
    return pcs


def _bip_counters(lines: Lines) -> dict[str, BipCounters]:
    lines.require("PCS Lane BIP Error Counters:")
    heading = lines.require(r"Even sublane\s+Odd sublane")[0]
    errors: dict[str, BipCounters] = {}
    while row := lines.take(r"Lane (\d+)\s*:\s*(\S+)(?:\s+(\S+))?"):
        check_new(errors, row[1], row[0])
        even, odd = row[2], row[3] or ""
        if not odd and row.start(2) >= heading.index("Odd"):
            even, odd = "", even
        errors[row[1]] = cast(BipCounters, integers(row[0], even=even, odd=odd))
    if not errors:
        raise ValueError(lines.line or "Missing BIP counters")
    return errors


def _alarms(lines: Lines) -> AlarmStatus:
    link = lines.require(r"PMA/PMD Rx Link is (.+)\.")[1]
    alarms = AlarmStatus(rx_link=link)
    while row := lines.take(r"(.+) (Ability|Fault)"):
        if row[2] == "Ability":
            alarms.setdefault("abilities", []).append(row[1])
        else:
            alarms.setdefault("faults", []).append(row[0])
    return alarms


_POWER = r"(?P<direction>Tx|Rx) power\s*:\s*(\S+) mW \(\s*(\S+) dBm\)"


def _reading(entry: object, key: str, value: str, row: str) -> None:
    target = cast(dict[str, float], entry)
    check_new(target, key, row)
    if not placeholder(value):
        if not re.fullmatch(r"[-+]?\d+(?:\.\d+)?", value):
            raise ValueError(row)
        target[key] = float(value)


def _analog(lines: Lines, module: Cpak) -> None:
    if lines.take("Module Analog A/D value:"):
        if voltage := lines.take(r"Power supply voltage\s*:\s*(\S+) V"):
            _reading(module, "power_supply_voltage_v", voltage[1], voltage[0])
        if temp := lines.take(r"Temperature\s*:\s*(\S+) degC"):
            _reading(module, "temperature_c", temp[1], temp[0])
    if not lines.take("Network lane A/D value:"):
        return
    seen: set[tuple[str, str]] = set()
    while row := lines.take(r"(?:Lane (?P<lane>\d+)|Total) " + _POWER):
        key = row["lane"], row["direction"]
        if key in seen:
            raise ValueError(f"Duplicate reading: {row[0]}")
        seen.add(key)
        if row["lane"]:
            readings = module.setdefault("lanes", {}).setdefault(row["lane"], Power())
        else:
            readings = module.setdefault("total_power", Power())
        prefix = row["direction"].lower() + "_power_"
        _reading(readings, prefix + "mw", row[3], row[0])
        _reading(readings, prefix + "dbm", row[4], row[0])


def _cpak(lines: Lines) -> tuple[str, Cpak]:
    lines.require("CPAK section:")
    lines.require("=+")
    check = _value(lines, "Quack check")
    lines.require("CPAK General Information:")
    module = _value(lines, "Module Identifier")
    code = _value(lines, "Ethernet Application Code")
    state = _value(lines, "Module State")
    power_class = _number(lines, "Power Class")
    max_power = _number(lines, "Maximum Power Consumption", " mW")
    lines.require("CPAK Vendor Information:")
    vendor = _value(lines, "Vendor Name")
    pn = _value(lines, "Vendor PN")
    serial = _value(lines, "Vendor SN")
    oui = _value(lines, "Vendor OUI")
    lines.take("Lot Code:")
    date = _value(lines, "DATE CODE(YYYY/MM/DD)")
    hw = _value(lines, "CPAK MSA Hardware Version")
    mdio = _value(lines, "CPAK MSA MDIO Version")
    vendor_hw = _value(lines, "Vendor Hardware Version")
    vendor_fw = _value(lines, "Vendor Firmware Version")
    lines.require("CPAK UDI Information:")
    compliant = _value(lines, "UDI Compliant")
    pid = _value(lines, "Cisco PID")
    vid = _value(lines, "Cisco VID")
    lines.require("CPAK Cisco Information:")
    name = _value(lines, "Vendor Name")
    part = lines.require(r"Cisco PN\s*:\s*(\S+)\s+Rev (\S+)")
    sn = _value(lines, "Cisco SN")
    lines.require("CPAK Detail Information:")
    lines.require("Number of lanes supported:")
    network = _number(lines, "Number of network lanes")
    host = _number(lines, "Number of host lanes")
    lines.require("Time required by module:")
    up = _number(lines, "Maximum high-power-up time", " s")
    down = _number(lines, "Maximum high-power-down time", " s")
    on = _number(lines, "Maximum tx-turn-on time", " s")
    off = _number(lines, "Maximum tx-turn-off time", " ms")
    lines.require("Module general control:")
    controls: dict[str, str] = {}
    while row := lines.take(r"(.+) asserted\s*:\s*(\S+)"):
        check_new(controls, row[1], row[0])
        controls[row[1]] = row[2]
    cpak = Cpak(
        quack_check=check,
        module_identifier=module,
        ethernet_application_code=code,
        module_state=state,
        power_class=power_class,
        maximum_power_consumption_mw=max_power,
        vendor_name=vendor,
        vendor_part_number=pn,
        vendor_oui=oui,
        date_code=date,
        msa_hardware_version=hw,
        msa_mdio_version=mdio,
        vendor_hardware_version=vendor_hw,
        vendor_firmware_version=vendor_fw,
        udi_compliant=compliant,
        cisco_pid=pid,
        cisco_vid=vid,
        cisco_vendor_name=name,
        cisco_part_number=part[1],
        cisco_revision=part[2],
        cisco_serial_number=sn,
        network_lanes=network,
        host_lanes=host,
        max_high_power_up_seconds=up,
        max_high_power_down_seconds=down,
        max_tx_turn_on_seconds=on,
        max_tx_turn_off_ms=off,
        controls_asserted=controls,
    )
    _analog(lines, cpak)
    return serial, cpak


def _diagnostics(lines: Lines) -> tuple[str, Diagnostics]:
    pcs = _pcs(lines)
    lines.require("General Info:")
    lines.require("=+")
    lines.require("PMA/PMD:")
    lines.require("=+")
    previous = _alarms(lines) if lines.take("Previous Alarm Status:") else None
    lines.require("Current Alarm Status:")
    current = _alarms(lines)
    serial, cpak = _cpak(lines)
    diagnostics = Diagnostics(pcs=pcs, current_alarm_status=current, cpak=cpak)
    if previous:
        diagnostics["previous_alarm_status"] = previous
    return serial, diagnostics


_HEX = r"0x[\da-fA-F]+"
_REGISTER = rf"\(Reg ({_HEX})=({_HEX})\)"


def _block(lines: Lines) -> dict[str, Register]:
    lines.require("-+")
    lines.require(r"Addr\s+Name\s+Value")
    block: dict[str, Register] = {}
    while row := lines.take(rf"({_HEX})\s+(.+?)\s+({_HEX})"):
        check_new(block, row[1], row[0])
        block[row[1]] = Register(name=row[2], value=row[3])
    if not block:
        raise ValueError(f"Missing registers before {lines.line}")
    return block


def _cpak_registers(lines: Lines) -> dict[str, dict[str, str]]:
    lines.require("CPAK Registers:")
    lines.require("=+")
    groups: dict[str, dict[str, str]] = {}
    while heading := lines.take(r"((?:(?:HOST|NETWORK) LANE )?N?VR \d+) Registers:"):
        check_new(groups, heading[1], heading[0])
        group: dict[str, str] = {}
        while lines.line.startswith("(Reg"):
            row = lines.require(rf"{_REGISTER}(?:\s+{_REGISTER})*")[0]
            for address, value in re.findall(_REGISTER, row):
                check_new(group, address, row)
                group[address] = value
        if not group:
            raise ValueError(lines.line or heading[0])
        groups[heading[1]] = group
    if not groups:
        raise ValueError(lines.line or "Missing CPAK registers")
    return groups


def _registers(lines: Lines) -> Registers:
    controller = lines.require(r"OTN Controller (\d+) common register:")
    lines.require("TOP_MPIF Block :")
    top = _block(lines)
    banks: dict[str, dict[str, Register]] = {}
    while bank := lines.take(r"SDS_COMMON Block : BANK (\S+)"):
        check_new(banks, bank[1], bank[0])
        banks[bank[1]] = _block(lines)
    lines.require("ILKN_CORE Block :")
    ilkn = _block(lines)
    port = lines.require(r"Port/(\d+) register:")
    lines.require("SDS_COMMON Block : line")
    return Registers(
        otn_controller=int(controller[1]),
        top_mpif=top,
        sds_common=banks,
        ilkn_core=ilkn,
        port=int(port[1]),
        sds_common_line=_block(lines),
        cpak=_cpak_registers(lines),
    )


def _interfaces(lines: Lines) -> ShowControllersHundredGigEAllResult:
    result = ShowControllersHundredGigEAllResult(interfaces={})
    while row := lines.take(r"Operational data for interface (\S+):"):
        name = canonical_interface_name(row[1], os=OS.CISCO_IOSXR)
        check_new(result["interfaces"], name, row[0])
        result["interfaces"][name] = _operational(lines)
    if not result["interfaces"]:
        raise ValueError(lines.line or "Missing operational data")
    while row := lines.take(r"Management information for interface (\S+):"):
        name = canonical_interface_name(row[1], os=OS.CISCO_IOSXR)
        management = result.setdefault("management", {})
        check_new(management, name, row[0])
        management[name] = _management(lines)
    while row := lines.take(rf"Operational address: ({MAC_ADDRESS})"):
        states = result.setdefault("mac_states", {})
        check_new(states, row[1], row[0])
        states[row[1]] = _mac_state(lines)
    return result


@register(OS.CISCO_IOSXR, "show controllers HundredGigE all")
class ShowControllersHundredGigEAllParser(
    BaseParser[
        ShowControllersHundredGigEAllResult,
        "ShowControllersHundredGigEAllResultWithNulls",
    ]
):
    """Parse show controllers HundredGigE all."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowControllersHundredGigEAllResult:
        """Read show controllers HundredGigE all output."""
        lines = Lines(without_prompt(output))
        result = _interfaces(lines)
        # Port numbers repeat across cards. Neither PLIM nor the register
        # dump prints a slot, so preserve their independent display orders.
        while lines.line.startswith("PLIM type "):
            result.setdefault("plim", []).append(_plim(lines))
        while lines.take("PCS"):
            serial, diagnostics = _diagnostics(lines)
            modules = result.setdefault("diagnostics", {})
            check_new(modules, serial, f"Vendor SN: {serial}")
            modules[serial] = diagnostics
        while xgxs := lines.take("No XGXS present"):
            result.setdefault("xgxs", []).append(xgxs[0])
        while lines.take("Regs Info"):
            result.setdefault("registers", []).append(_registers(lines))
        if lines.line:
            raise ValueError(lines.line)
        return result
