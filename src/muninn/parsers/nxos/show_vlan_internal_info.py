"""Parse NX-OS VLAN manager globals and VLAN state."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.parsers.nxos._routing import fields
from muninn.parsers.nxos._tables import blocks
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_vlan_internal_info import (
        ShowVlanInternalInfoResultWithNulls,
    )


VdcId = Annotated[str, SchemaDoc("Virtual device context ID.")]


class GlobalInfo(TypedDict, total=False):
    """Global manager and logging settings."""

    build_date: str
    mts_appcode: int
    global_lock_id: int
    global_lock: str
    vtp_reserved_vlans_present: str
    requester_sap: int
    pvlan_fex_trunk_knob: str
    all_pvlans_in_system: str
    write_to_file: int
    log_trace_to_file: int
    log_errors_to_file: int
    log_debug_pss_to_file: int
    log_debug_db_to_file: int
    log_debug_vpc_to_file: int


class Configuration(TypedDict, total=False):
    """Per-VLAN configuration storage and flags."""

    vlan_configuration: str
    configmode_operation_in_progress: int
    config_pss_uri: str
    saved_config_pss_uri: str
    vlan_mgr_init_done: int
    long_vlan_name_knob: int
    long_vlan_name_gsdb: int


class Vlan(TypedDict, total=False):
    """VLAN state and its SDB counterparts."""

    entry_no: int
    bd_id: int
    bd_id_orig: int
    vlan_type: str
    vlan_type_code: int
    sdb_vlan_type: str
    sdb_vlan_type_code: int
    sdb_vlan_type_err: str
    oper: str
    vlan_state: str
    vlan_oper: str
    sdb_oper_state: str
    sdb_oper_state_code: int
    sdb_oper_state_err: str
    oper_up_technologies: str
    oper_down_technologies: str
    configured_technologies: str
    vlan_shut_state: str
    vlan_modes_code: int
    vlan_modes: str
    sdb_vlan_mode_code: int
    sdb_vlan_mode: str
    sdb_vlan_mode_err: str
    n_access_ports: int
    n_native_ports: int
    mtu: int
    internal_state: int
    cfg_flags: int
    vlan_name: str
    segment_id: int
    segment_id_err: str
    segment_id_sdb: int


class ShowVlanInternalInfoResult(TypedDict):
    """VLAN manager globals, configuration, and VDC tables."""

    global_info: GlobalInfo
    configuration: Configuration
    vdcs: dict[VdcId, dict[VlanId, Vlan]]


_GLOBAL = (
    r"Build date: (?P<build_date>.+)",
    r"vlan-mgr MTS appcode: (?P<mts_appcode>\S+)",
    r"Global Lock\((?P<global_lock_id>\d+)\) (?P<global_lock>.+)",
    r"Is VTP Reserved VLANs Present: (?P<vtp_reserved_vlans_present>.+)",
    r"vdc_info_db\.requester_sap (?P<requester_sap>\S+)",
    r"PVLAN fex trunk knob - (?P<pvlan_fex_trunk_knob>.+)",
    r"All PVLANs in system -\s*(?P<all_pvlans_in_system>.*)",
    r"Write to file Variable\s*:\s*(?P<write_to_file>\S+)",
    r"Log Trace to file Variable\s*:\s*(?P<log_trace_to_file>\S+)",
    r"Log Errors to file Variable\s*:\s*(?P<log_errors_to_file>\S+)",
    r"Log debug pss to file Variable\s*:\s*(?P<log_debug_pss_to_file>\S+)",
    r"Log debug db to file Variable\s*:\s*(?P<log_debug_db_to_file>\S+)",
    r"Log debug vpc to file Variable\s*:\s*(?P<log_debug_vpc_to_file>\S+)",
)
_CONFIG = (
    r"vlan configuration (?P<vlan_configuration>.+)",
    (
        r"VLAN configmode operation in progress flag "
        r"(?P<configmode_operation_in_progress>\S+)"
    ),
    r"config pss uri (?P<config_pss_uri>.+)",
    r"saved config pss uri (?P<saved_config_pss_uri>.+)",
    r"vlan_mgr_init_done flag (?P<vlan_mgr_init_done>\S+)",
    (
        r"long vlan name knob (?P<long_vlan_name_knob>\d+)"
        r"\(in gsdb (?P<long_vlan_name_gsdb>\d+)\)"
    ),
)
_VLAN = (
    r"vdc (\d+) bd_id = (?P<bd_id>\S+), bd_id_orig = (?P<bd_id_orig>\S+), "
    r"vlan_type = (?P<vlan_type>\S+)\((?P<vlan_type_code>\d+)\)",
    r"sdb_vlan_type (?P<sdb_vlan_type>\S+)\((?P<sdb_vlan_type_code>\d+), "
    r"err (?P<sdb_vlan_type_err>\S+)\), oper =\s*(?P<oper>.+)",
    r"vlan_state = (?P<vlan_state>.+?), vlan_oper = (?P<vlan_oper>.+?),\s+"
    r"sdb_oper_state (?P<sdb_oper_state>.+?)\((?P<sdb_oper_state_code>\d+), "
    r"err (?P<sdb_oper_state_err>\S+)\)",
    r"oper up technologies:\s*(?P<oper_up_technologies>.*?)\s+"
    r"oper down technologies:\s*(?P<oper_down_technologies>.*?)\s+"
    r"configured technologies:\s*(?P<configured_technologies>.*)",
    r"vlan_shut_state = (?P<vlan_shut_state>.+?), vlan_modes = "
    r"\((?P<vlan_modes_code>\d+)\)(?P<vlan_modes>.+)",
    r"sdb_vlan_mode (?P<sdb_vlan_mode_code>\d+)\((?P<sdb_vlan_mode>.+?), "
    r"err (?P<sdb_vlan_mode_err>\S+)\), n_access_ports (?P<n_access_ports>\S+), "
    r"n_native_ports (?P<n_native_ports>\S+)",
    r"mtu = (?P<mtu>\S+), internal_state = (?P<internal_state>\S+), "
    r"cfg_flags (?P<cfg_flags>\S+)",
    r"vlan_name = (?P<vlan_name>.+?)\s+segment_id = (?P<segment_id>\S+)"
    r"\(err (?P<segment_id_err>\S+), sdb (?P<segment_id_sdb>\S+)\)",
)


def _values(
    rows: list[str], patterns: tuple[str, ...], schema: type
) -> dict[str, object]:
    converters = {
        key: int for key, kind in schema.__annotations__.items() if kind is int
    }
    return fields(rows, patterns, **converters)


@register(OS.CISCO_NXOS, "show vlan internal info")
class ShowVlanInternalInfoParser(
    BaseParser[ShowVlanInternalInfoResult, "ShowVlanInternalInfoResultWithNulls"]
):
    """Parse VLAN manager globals and VLAN state."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VLAN, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVlanInternalInfoResult:
        """Parse the CLI output."""
        rows = list(lines(output, "show vlan internal info"))
        if not rows or rows[0] != "VLAN_INFO_GLOBAL" or "Per VLAN Details" not in rows:
            raise ValueError(f"Expected VLAN manager headings: {rows[:1]}")
        split = rows.index("Per VLAN Details")
        globals_ = cast(GlobalInfo, _values(rows[1:split], _GLOBAL, GlobalInfo))
        details = rows[split + 1 :]
        if not details or not re.fullmatch("=+", details[0]):
            raise ValueError(f"Expected VLAN details divider: {details[:1]}")
        start = next(
            (i for i, row in enumerate(details) if row.startswith("Entry No:")),
            len(details),
        )
        config = cast(Configuration, _values(details[1:start], _CONFIG, Configuration))
        result = ShowVlanInternalInfoResult(
            global_info=globals_, configuration=config, vdcs={}
        )
        for header, body in blocks(details[start:], r"Entry No: (\d+)"):
            if (
                len(body) < 2
                or not (vlan := re.fullmatch(r"vlan id (\d+)", body[0]))
                or not (vdc := re.fullmatch(_VLAN[0], body[1]))
            ):
                raise ValueError(f"Invalid VLAN entry: {body[:2]}")
            entry = cast(Vlan, _values(body[1:], _VLAN, Vlan))
            entry["entry_no"] = int(header[1])
            insert(result["vdcs"].setdefault(vdc[1], {}), vlan[1], entry, body[0])
        return result
