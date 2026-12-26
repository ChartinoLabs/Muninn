"""Parse IOS-XE 'show network-clocks synchronization detail' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.tags import ParserTag

from ._timing import (
    Fields,
    add,
    blocks,
    flag,
    interface,
    lines,
    present,
    read_field,
    table,
)
from .show_network_clocks_synchronization import ClockSource
from .show_network_clocks_synchronization_global import GLOBAL_FIELDS, ClockSettings

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_network_clocks_synchronization_detail import (
        ShowNetworkClocksSynchronizationDetailResultWithNulls,
    )


class StateMachine(TypedDict):
    """Synchronization state machine and running status."""

    name: str
    running: str
    state: str


class DetailSettings(ClockSettings):
    """Global settings, source count, and switch status."""

    clock_state: NotRequired[str]
    force_switch: NotRequired[bool]
    manual_switch: NotRequired[bool]
    synchronization_sources: NotRequired[int]
    squelch_threshold: NotRequired[str]
    state_machine: NotRequired[StateMachine]
    last_transition_recorded: NotRequired[str]


class NetworkClockInterfaceRow(TypedDict):
    """Nominated source with optional quality, priority, and ESMC columns."""

    interface: str
    selected: NotRequired[bool]
    force_selected: NotRequired[bool]
    manually_switched: NotRequired[bool]
    sig_type: NotRequired[str]
    mode_ql: NotRequired[str]
    prio: NotRequired[int]
    ql_in: NotRequired[str]
    esmc_tx: NotRequired[str]
    esmc_rx: NotRequired[str]


class LocalInterface(TypedDict):
    """Synchronization settings, alarms, and indexes for one clock source."""

    signal_type: NotRequired[str]
    mode: NotRequired[str]
    ssm_tx: NotRequired[str]
    ssm_rx: NotRequired[str]
    esmc_tx: NotRequired[str]
    esmc_rx: NotRequired[str]
    priority: NotRequired[int]
    ql_receive: NotRequired[str]
    ql_receive_configured: NotRequired[str]
    ql_receive_overrided: NotRequired[str]
    ql_transmit: NotRequired[str]
    ql_transmit_configured: NotRequired[str]
    hold_off: NotRequired[int]
    wait_to_restore: NotRequired[int]
    lock_out: NotRequired[bool]
    signal_fail: NotRequired[bool]
    alarms: NotRequired[bool]
    active_alarms: NotRequired[str]
    slot_disabled: NotRequired[bool]
    snmp_input_source_index: NotRequired[int]
    snmp_parent_list_index: NotRequired[int]
    description: NotRequired[str]


class ShowNetworkClocksSynchronizationDetailResult(TypedDict):
    """Clock settings, nominated sources, and local interface details."""

    settings: NotRequired[DetailSettings]
    interfaces: NotRequired[dict[ClockSource, NetworkClockInterfaceRow]]
    local_interfaces: NotRequired[dict[ClockSource, LocalInterface]]


_SETTINGS: Fields = {
    **GLOBAL_FIELDS,
    "Clock State": ("clock_state", str),
    "Force Switch": ("force_switch", flag),
    "Manual Switch": ("manual_switch", flag),
    "Number of synchronization sources": ("synchronization_sources", int),
    "Squelch Threshold": ("squelch_threshold", str),
    "Last transition recorded": ("last_transition_recorded", str),
}
LOCAL_FIELDS: Fields = {
    "Signal Type": ("signal_type", str),
    "Mode": ("mode", str),
    "SSM Tx": ("ssm_tx", str),
    "SSM Rx": ("ssm_rx", str),
    "ESMC Tx": ("esmc_tx", str),
    "ESMC Rx": ("esmc_rx", str),
    "Priority": ("priority", int),
    "QL Receive": ("ql_receive", str),
    "QL Receive Configured": ("ql_receive_configured", str),
    "QL Receive Overrided": ("ql_receive_overrided", str),
    "QL Transmit": ("ql_transmit", str),
    "QL Transmit Configured": ("ql_transmit_configured", str),
    "Hold-off": ("hold_off", int),
    "Wait-to-restore": ("wait_to_restore", int),
    "Lock Out": ("lock_out", flag),
    "Signal Fail": ("signal_fail", flag),
    "Alarms": ("alarms", flag),
    "Active Alarms": ("active_alarms", str),
    "Slot Disabled": ("slot_disabled", flag),
    "SNMP input source index": ("snmp_input_source_index", int),
    "SNMP parent list index": ("snmp_parent_list_index", int),
    "Description": ("description", str),
}
_LEGEND = re.compile(
    r"Symbols:\s+En - Enable, Dis - Disable, Adis - Admin Disable|NA - Not Applicable"
    r"|[*#&]\s+- Synchronization source (?:selected|force selected|manually switched)"
)
_MACHINE = re.compile(r"sm\((.+)\), running (\S+), state (.+)")


def _settings(rows: list[str]) -> DetailSettings:
    entry: dict[str, object] = {}
    for line in rows:
        if _LEGEND.fullmatch(line):
            continue
        if match := _MACHINE.fullmatch(line):
            machine = StateMachine(name=match[1], running=match[2], state=match[3])
            add(entry, "state_machine", machine, line)
        else:
            read_field(entry, _SETTINGS, line)
    return cast(DetailSettings, entry)


_HEADINGS = ("Interface", "SigType", "Mode/QL", "Prio", "QL_IN", "ESMC Tx", "ESMC Rx")
_COLUMNS = ("sig_type", "mode_ql", "prio", "ql_in", "esmc_tx", "esmc_rx")


def _source(line: str, fields: list[str]) -> NetworkClockInterfaceRow:
    match = re.fullmatch(rf"([*#&]?)\s*(Internal|{INTERFACE_NAME})", fields[0])
    if not match:
        raise ValueError(f"Invalid nominated clock source: {line}")
    row: dict[str, object] = {"interface": interface(match[2])}
    if match[1]:
        row["selected"] = True
    if match[1] == "#":
        row["force_selected"] = True
    if match[1] == "&":
        row["manually_switched"] = True
    for key, value in zip(_COLUMNS, fields[1:], strict=True):
        if not present(value):
            continue
        if " " in value or (key == "prio" and not value.isdecimal()):
            raise ValueError(f"Invalid nominated clock source: {line}")
        row[key] = int(value) if key == "prio" else value
    return cast(NetworkClockInterfaceRow, row)


def _nominated(rows: list[str]) -> dict[str, NetworkClockInterfaceRow]:
    entries: dict[str, NetworkClockInterfaceRow] = {}
    for line, fields in table(rows, _HEADINGS):
        row = _source(line, fields)
        add(entries, row["interface"], row, line)
    if not entries:
        raise ValueError("Missing nominated sources")
    return entries


def _local_interfaces(rows: list[str], *, t0: bool) -> dict[str, LocalInterface]:
    entries: dict[str, LocalInterface] = {}
    if rows and re.fullmatch(r"=+" if t0 else r"-+", rows[0]):
        rows.pop(0)
    prefix = "" if t0 else r"Local Interface:\s*"
    for header, body in blocks(rows, rf"{prefix}(Internal|{INTERFACE_NAME})"):
        if t0 and body and SEPARATOR_DASH_RE.fullmatch(body[0]):
            body.pop(0)
        entry: dict[str, object] = {}
        for line in body:
            read_field(entry, LOCAL_FIELDS, line)
        if not entry:
            raise ValueError(f"Missing source details: {header[0]}")
        add(entries, interface(header[1]), cast(LocalInterface, entry), header[0])
    if not entries:
        raise ValueError("Missing local interfaces")
    return entries


@register(OS.CISCO_IOSXE, "show network-clocks synchronization global detail")
@register(OS.CISCO_IOSXE, "show network-clocks synchronization t0")
@register(OS.CISCO_IOSXE, "show network-clocks synchronization t0 detail")
@register(OS.CISCO_IOSXE, "show network-clocks synchronization detail")
class ShowNetworkClocksSynchronizationDetailParser(
    BaseParser[
        ShowNetworkClocksSynchronizationDetailResult,
        "ShowNetworkClocksSynchronizationDetailResultWithNulls",
    ]
):
    """Parse show network-clocks synchronization detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowNetworkClocksSynchronizationDetailResult:
        """Read the reported network-clocks synchronization detail data."""
        result: ShowNetworkClocksSynchronizationDetailResult = {}
        command = (
            r"show network-clocks synchronization "
            r"(?:global detail|t0(?: detail)?|detail)"
        )
        raw = lines(output, command, aligned=True)
        rows = [line.strip() for line in raw]
        t0 = "T0 selection process inputs:" in rows
        local = "T0 selection process inputs:" if t0 else "Interface:"
        if local in rows:
            split = rows.index(local)
            result["local_interfaces"] = _local_interfaces(rows[split + 1 :], t0=t0)
            rows = rows[:split]
        nominated = "Nominated Interfaces"
        if "Nominated Interfaces for T0" in rows:
            nominated = "Nominated Interfaces for T0"
        if nominated in rows:
            split = rows.index(nominated)
            result["interfaces"] = _nominated(raw[split + 1 : len(rows)])
            rows = rows[:split]
        if settings := _settings(rows):
            result["settings"] = settings
        if not result:
            raise ValueError("Missing synchronization details")
        return result
