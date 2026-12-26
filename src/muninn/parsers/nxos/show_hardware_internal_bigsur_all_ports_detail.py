"""Parse NX-OS Bigsur port configuration, diagnostics, and transceiver state."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import insert, placeholder
from ._fields import add_field, field_value
from ._routing import MISSING, fields, interface_name, present, row_fields
from ._tables import NUMBER, blocks, raw_lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_hardware_internal_bigsur_all_ports_detail import (
        ShowHardwareInternalBigsurAllPortsDetailResultWithNulls,
    )

PortName = Annotated[str, SchemaDoc("Bigsur port name.")]
LaneNumber = Annotated[str, SchemaDoc("Serdes lane number.")]
BlockIndex = Annotated[str, SchemaDoc("FI block lock index in hexadecimal.")]
Statistic = Annotated[str, SchemaDoc("MAC statistic name.")]
RegisterIndex = Annotated[str, SchemaDoc("Transmit register array index.")]
FlagName = Annotated[str, SchemaDoc("Transceiver flag name.")]


class CardConfig(TypedDict, total=False):
    """Physical and logical port assignments."""

    if_index: str
    instance_index: int
    instance_slot: int
    instance_asic: int
    asic_eport: int
    logical_port: int
    front_port: int
    state: str
    bigsur_eport: int
    port_type: str
    type: int
    fw_instance: int
    speed: int | str


class ClientConfig(TypedDict, total=False):
    """Administrative settings and flow control."""

    admin_state: str
    mtu: int
    duplexity: str
    auto_neg_state: str
    fast_1g_an_timer: str
    speed: int | str
    debounce_time_ms: int
    linkup_debounce_time_ms: int
    sat_fabric_mode: str
    port_flow_ctrl: int
    class_flow_ctrl7_0: str
    class_flow_ctrl_mask_rx: str
    class_flow_ctrl_mask_tx: str


class PortOper(TypedDict, total=False):
    """Operational link state and transitions."""

    link_state: str
    oper_speed: int | str
    oper_duplexity: str
    oper_port_flow_ctrl: int
    up_count: int
    down_count: int


class Miscellaneous(TypedDict, total=False):
    """Module mode and diagnostics."""

    slot: int
    mm_inst: int
    mm_mode: str
    diag_sts: str
    mac_status_polling: int


class Clause73An(TypedDict, total=False):
    """Clause 73 autonegotiation."""

    an_state: str
    an_timer: str
    link_fail_inhibit_timer: str
    an_disabled: int


class BringUp(TypedDict, total=False):
    """Port bring-up state machine and hardware overrides."""

    mm_port_state: str
    mm_port_timer: str
    remote_fault_disable: int
    adaptive_tuning_disable: int
    link_recovery_disable: int
    link_bring_down_disable: int
    dfe_tuning_disable: int
    force_qsfp_removal: int
    force_qsfp_insertion: int
    force_qsfp_fiber_type: int
    force_qsfp_copper_type: int


class DfeTune(TypedDict, total=False):
    """Lane identifier and packed equalizer settings as printed."""

    identifier: str
    dfe_a: str
    dfe_b: str
    tune_register: str
    tune_result: str


class SBus(TypedDict, total=False):
    """Serdes addresses, equalizer results, and FI block locks."""

    serdes_lanes: str
    serdes: list[str]
    dfe_tune_result: dict[LaneNumber, DfeTune]
    fi_block_lock: dict[BlockIndex, str]


class XcvrCard(TypedDict, total=False):
    """Transceiver control pins and transmit registers."""

    logical_port: int
    sfp_ctrl_bigsur: int
    sfp_ctrl_port: int
    phy_bigsur: int
    phy_mdio_addr: int
    phy_mdio_master: int
    phy_reset_bigsur: int
    phy_reset_spio: int
    phy_prom_shared: int
    serdes_txdata: dict[RegisterIndex, str]
    phy_pmd_tx: dict[RegisterIndex, str]


class DevAddress(TypedDict, total=False):
    """Transceiver component addresses."""

    pma_pmd_devaddr: int
    pcs_devaddr: int
    phyxs_devaddr: int
    xcvr_devaddr: int


class XcvrMisc(TypedDict, total=False):
    """Transceiver hardware and initialization status."""

    phy_present: int
    phy_type: int
    sfp_acc_type: int
    dfe_timer: int
    dfe_timer_running: int
    init_wait_count: int
    do_tx_disable_clr: int
    tx_disable_clr_cnt: int
    qsa_status: int
    connector_type: str
    usb_bus_num: int
    usb_dev_num: int
    usb_priv: str
    reset_done: str


class LinkEvent(TypedDict, total=False):
    """Timestamp and microsecond offset printed for a link transition."""

    usecs: int
    after: str


class Link(TypedDict, total=False):
    """Transceiver port state and debounce timers."""

    port: str
    state: str
    insert_debounce_timer: str
    link_debounce_timer: str
    linkup_debounce_timer: str
    presence_detect_timer: str
    tx_enable_signal: str
    debounce_timeout_seconds: float
    linkup_debounce_timeout_seconds: float
    link_up: LinkEvent
    link_dn_debounce_start: LinkEvent
    link_debounce_end: LinkEvent


class Counters(TypedDict, total=False):
    """Bit errors and link transition counts."""

    bit_error_rate: int
    bit_error_rate_since_linkup: int
    error_blocks: int
    error_blocks_since_linkup: int
    link_up: int
    link_dn: int
    link_debounced_with_link_up: int
    link_debounced_with_link_up_since_last_enable: int


class Xcvr(TypedDict, total=False):
    """Optional transceiver report for a front-panel port."""

    card_config: XcvrCard
    dev_address: DevAddress
    misc: XcvrMisc
    flags: dict[FlagName, str]
    link: Link
    counters: Counters


class Port(TypedDict, total=False):
    """Hardware settings, diagnostics, and counters for one Bigsur port."""

    card_config: CardConfig
    port_client_config: ClientConfig
    port_oper: PortOper
    miscellaneous: Miscellaneous
    clause_73_an: Clause73An
    bring_up: BringUp
    sbus_addresses: SBus
    mac_statistics: dict[Statistic, int]
    xcvr: Xcvr


class ShowHardwareInternalBigsurAllPortsDetailResult(TypedDict):
    """Bigsur diagnostics by port name."""

    ports: dict[PortName, Port]


def _key(label: str) -> str:
    return "_".join(label.lower().replace("-", "_").split())


def _settings(rows: list[str], schema: type) -> dict[str, object]:
    data: dict[str, object] = {}
    for row in rows:
        label, value = field_value(row)
        key = _key(label.removesuffix(" is"))
        if key in ("debounce_time", "linkup_debounce_time"):
            key += "_ms"
            value = value.removesuffix("ms")
        if key == "class_flow_ctrl_msk" and schema is ClientConfig:
            mask = fields(
                [row],
                (
                    r"class_flow_ctrl msk\s*:\s*rx (?P<class_flow_ctrl_mask_rx>\S+), "
                    r"tx (?P<class_flow_ctrl_mask_tx>\S+)",
                ),
            )
            for name, item in mask.items():
                insert(data, name, item, row)
        elif schema is XcvrCard and (
            m := re.fullmatch(r"(serdes_txdata|phy_pmd_tx)\[(\d+)\]", key)
        ):
            if not placeholder(value):
                registers = cast(dict[str, str], data.setdefault(m[1], {}))
                insert(registers, m[2], value, row)
        else:
            add_field(data, schema, key, value, row)
    return data


def _lane(rows: list[str]) -> DfeTune:
    data: dict[str, str] = {}
    for row in rows:
        m = re.fullmatch(r"<([^>]+)>(?::DFE ([AB])| DFE Tune \[([^]]+)\]): (.+)", row)
        if not m or data.setdefault("identifier", m[1]) != m[1]:
            raise ValueError(f"Invalid DFE row: {row}")
        if m[3] and not placeholder(m[3]):
            insert(data, "tune_register", m[3], row)
        if not placeholder(m[4]):
            key = "tune_result" if m[3] else "dfe_" + m[2].lower()
            insert(data, key, m[4], row)
    return cast(DfeTune, data)


def _serdes(data: dict[str, object], header: re.Match[str]) -> None:
    addresses = [s for s in header[2].split(", ") if not placeholder(s)]
    if addresses:
        insert(data, "serdes", addresses, header[0])
    if header[1]:
        insert(data, "serdes_lanes", header[1], header[0])


def _sbus(rows: list[str]) -> SBus:
    data: dict[str, object] = {}
    lanes: dict[str, DfeTune] = {}
    locks: dict[str, str] = {}
    heading = (
        r"Serdes(?: lanes (\d+-\d+))?\s*:\s*(.+)|DFE Tune result\s*:|"
        rf"Lane (\d+):|FI block lock (\w+): ({MISSING}|\S+)"
    )
    for header, body in blocks(rows, heading):
        if header[3] and "dfe_tune_result" in data:
            insert(lanes, header[3], _lane(body), header[0])
            continue
        if body:
            raise ValueError(f"Unexpected SBus row: {body[0]}")
        if header[2]:
            _serdes(data, header)
        elif header[4]:
            if present(header[5]):
                insert(locks, header[4], header[5], header[0])
        elif header[3]:
            raise ValueError(f"Unexpected DFE lane: {header[0]}")
        else:
            insert(data, "dfe_tune_result", lanes, header[0])
    if locks:
        data["fi_block_lock"] = locks
    return cast(SBus, data)


def _mac(rows: list[str]) -> dict[str, int]:
    counters: dict[str, int] = {}
    for row in rows:
        if re.fullmatch(r"MAC Statistic\s+\| Value|-+\+-+", row):
            continue
        if not (m := re.fullmatch(rf"(\w[\w.]+)\s+\|\s*({NUMBER})?", row)):
            raise ValueError(f"Invalid MAC statistic: {row}")
        if not placeholder(m[2]):
            insert(counters, m[1], int(m[2]), row)
    return counters


_LINK = (
    r"State: (?P<state>.+)",
    r"XCVR insert debounce timer (?P<insert_debounce_timer>.+)",
    r"XCVR link debounce timer (?P<link_debounce_timer>.+)",
    r"XCVR linkup debounce timer (?P<linkup_debounce_timer>.+)",
    r"XCVR presence detect timer (?P<presence_detect_timer>.+)",
    r"TX enable signal is (?P<tx_enable_signal>.+)",
    rf"Debounce timeout: (?P<debounce_timeout_seconds>{MISSING}|\S+) seconds",
    r"Linkup Debounce timeout: "
    rf"(?P<linkup_debounce_timeout_seconds>{MISSING}|\S+) seconds",
)


def _link(port: str, rows: list[str]) -> Link:
    events: dict[str, LinkEvent] = {}
    settings = []
    for row in rows:
        if m := re.fullmatch(
            r"(Link up|Link dn debounce start|Link debounce end)\s*: "
            rf"(?P<usecs>{NUMBER}) usecs after (?P<after>.+)",
            row,
        ):
            event = cast(LinkEvent, row_fields(m, usecs=int))
            insert(events, _key(m[1]), event, row)
        else:
            settings.append(row)
    data = fields(
        settings,
        _LINK,
        debounce_timeout_seconds=float,
        linkup_debounce_timeout_seconds=float,
    )
    return {"port": port, **data, **events}


_HEX = rf"(?:0x[\da-fA-F]+|{MISSING})"


def _link_count(data: dict[str, int], match: re.Match[str]) -> None:
    key = _key(match[1])
    values = {
        int(v, base) for v, base in ((match[2], 16), (match[3], 10)) if present(v)
    }
    if key not in Counters.__annotations__ or len(values) > 1:
        raise ValueError(f"Invalid link counter: {match[0]}")
    if values:
        insert(data, key, values.pop(), match[0])


def _counters(rows: list[str]) -> Counters:
    data: dict[str, int] = {}
    for row in rows:
        if row in ("Interrupt cntrs:", "Bit error cntrs:", "Link cntrs:"):
            continue
        if m := re.fullmatch(
            rf"(Bit Error Rate|Error blocks)\s*: ({_HEX}) "
            rf"\1\(since linkup\)\s*: ({_HEX})",
            row,
        ):
            if present(m[2]):
                insert(data, _key(m[1]), int(m[2], 16), row)
            if present(m[3]):
                insert(data, _key(m[1]) + "_since_linkup", int(m[3], 16), row)
        elif m := re.fullmatch(rf"(Link .+): ({_HEX}) \(({NUMBER})\)", row):
            _link_count(data, m)
        else:
            raise ValueError(f"Invalid transceiver counter: {row}")
    return cast(Counters, data)


def _flags(rows: list[str]) -> dict[str, str]:
    flags: dict[str, str] = {}
    for row in rows:
        if (
            row
            == "Link states:HF-HwFailure, ED-ErrDisabled, DB-Debounced, UP and DN-Down"
        ):
            continue
        name, value = field_value(row)
        if not name.startswith("XCVR_FLAG_"):
            raise ValueError(f"Invalid transceiver flag: {row}")
        if not placeholder(value):
            insert(flags, name, value, row)
    return flags


_XCVR_SECTIONS = {
    "Card Config info": ("card_config", XcvrCard),
    "Dev address info": ("dev_address", DevAddress),
    "Misc info": ("misc", XcvrMisc),
}


def _xcvr(rows: list[str]) -> Xcvr:
    data: dict[str, object] = {}
    heading = (
        r"Card Config info|Dev address info|Misc info|Xcvr flags|"
        r"Port (\d+/\d+):|Counters:"
    )
    for header, body in blocks(rows, heading):
        if header[1]:
            insert(data, "link", _link(header[1], body), header[0])
        elif header[0] == "Counters:":
            insert(data, "counters", _counters(body), header[0])
        elif header[0] == "Xcvr flags":
            insert(data, "flags", _flags(body), header[0])
        else:
            name, schema = _XCVR_SECTIONS[header[0]]
            insert(data, name, _settings(body, schema), header[0])
    return cast(Xcvr, data)


_PORT_SECTIONS = {
    "card-config": ("card_config", CardConfig),
    "port-client-config": ("port_client_config", ClientConfig),
    "port-oper": ("port_oper", PortOper),
    "miscellaneous": ("miscellaneous", Miscellaneous),
    "Clause 73 AN:": ("clause_73_an", Clause73An),
    "MM Port Bring Up state-machine:": ("bring_up", BringUp),
}
_DETAILS = {
    "SBus addresses:": ("sbus_addresses", _sbus),
    "MAC statistics:": ("mac_statistics", _mac),
    "XCVR port info:": ("xcvr", _xcvr),
}


def _port(port: str, rows: list[str]) -> Port:
    data: dict[str, object] = {}
    heading = (
        r"Bigsur port (\S+) (\S+) info:|Clause 73 AN:|MM Port Bring Up state-machine:|"
        r"SBus addresses:|MAC statistics:|XCVR port info:"
    )
    if "Done." in rows:
        end = rows.index("Done.")
        if end + 1 < len(rows):
            raise ValueError(f"Unexpected row after Done.: {rows[end + 1]}")
        rows.pop()
    for header, body in blocks(rows, heading):
        label = header[2] or header[0]
        if label in _DETAILS:
            name, parse = _DETAILS[label]
            insert(data, name, parse(body), header[0])
        elif label in _PORT_SECTIONS and (not header[1] or header[1] == port):
            name, schema = _PORT_SECTIONS[label]
            insert(data, name, _settings(body, schema), header[0])
        else:
            raise ValueError(f"Invalid Bigsur section: {header[0]}")
    return cast(Port, data)


@register(OS.CISCO_NXOS, "show hardware internal bigsur all-ports detail")
class ShowHardwareInternalBigsurAllPortsDetailParser(
    BaseParser[
        ShowHardwareInternalBigsurAllPortsDetailResult,
        "ShowHardwareInternalBigsurAllPortsDetailResultWithNulls",
    ]
):
    """Parse 'show hardware internal bigsur all-ports detail' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowHardwareInternalBigsurAllPortsDetailResult:
        """Group every diagnostic section under its Bigsur port."""
        ports: dict[str, Port] = {}
        rows = (row.strip() for row in raw_lines(output))
        for header, body in blocks(rows, r"Bigsur port (\S+) card-config info:"):
            port = _port(header[1], [header[0], *body])
            insert(ports, interface_name(header[1]), port, header[0])
        return {"ports": ports}
