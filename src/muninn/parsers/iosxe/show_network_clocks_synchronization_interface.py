"""Parse IOS-XE 'show network-clocks synchronization interface <interface>' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import (
    INTERFACE_ARGUMENT,
    INTERFACE_NAME,
    SEPARATOR_DASH,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

from ._security import Lines
from ._timing import Fields, add, flag, interface, read_field
from .show_network_clocks_synchronization_detail import LOCAL_FIELDS, LocalInterface

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_network_clocks_synchronization_interface import (
        ShowNetworkClocksSynchronizationInterfaceResultWithNulls,
    )


OutputName = Annotated[str, SchemaDoc("Nominated clock output, such as T0.")]


class NominatedOutput(TypedDict, total=False):
    """Source selection and SNMP indexes for a nominated output."""

    selected_source: bool
    priority: int
    force_switch: bool
    manual_switch: bool
    manual_switch_in_progress: bool
    dont_use: bool
    been_selected: bool
    snmp_input_source_index: int
    snmp_parent_source_index: int
    intf_sig_nv: int


class ClockInterface(LocalInterface):
    """Clock source settings, timers, and output nominations."""

    holdoff_configured: NotRequired[bool]
    wtr_configured: NotRequired[bool]
    reason_for_alarm_flag: NotRequired[int]
    hold_off_timer: NotRequired[str]
    wait_to_restore_timer: NotRequired[str]
    switchover_timer: NotRequired[str]
    esmc_tx_timer: NotRequired[str]
    esmc_rx_timer: NotRequired[str]
    tsm_delay_timer: NotRequired[str]
    nominated_outputs: NotRequired[dict[OutputName, NominatedOutput]]


class ShowNetworkClocksSynchronizationInterfaceResult(TypedDict):
    """Synchronization status by interface."""

    interfaces: dict[InterfaceName, ClockInterface]


_FIELDS: Fields = {
    **LOCAL_FIELDS,
    "Holdoff Configured": ("holdoff_configured", flag),
    "WTR Configured": ("wtr_configured", flag),
    "Lock out": ("lock_out", flag),
    "Reason for alarm flag": ("reason_for_alarm_flag", int),
    "Hold off Timer": ("hold_off_timer", str),
    "Wait to restore Timer": ("wait_to_restore_timer", str),
    "Switchover Timer": ("switchover_timer", str),
    "ESMC Tx Timer": ("esmc_tx_timer", str),
    "ESMC Rx Timer": ("esmc_rx_timer", str),
    "Tsm delay Timer": ("tsm_delay_timer", str),
}

_OUTPUT: Fields = {
    "Selected source": ("selected_source", flag),
    "Priority": ("priority", int),
    "Force Switch": ("force_switch", flag),
    "Manual Switch": ("manual_switch", flag),
    "Manual Switch in progress": ("manual_switch_in_progress", flag),
    "Don't Use": ("dont_use", flag),
    "Been Selected": ("been_selected", flag),
    "SNMP input source index": ("snmp_input_source_index", int),
    "SNMP parent source index": ("snmp_parent_source_index", int),
    "Intf_sig_nv": ("intf_sig_nv", int),
}


def _outputs(rows: Lines) -> dict[str, NominatedOutput]:
    outputs: dict[str, NominatedOutput] = {}
    rows.expect(SEPARATOR_DASH)
    while rows.rows:
        name = rows.expect(r"T\d+")[0]
        rows.expect(SEPARATOR_DASH)
        entry: dict[str, object] = {}
        while rows.rows and not re.fullmatch(r"T\d+", rows.next_line):
            read_field(entry, _OUTPUT, rows.rows.popleft())
        if not entry:
            raise ValueError(f"Missing selection data for {name}")
        add(outputs, name, cast(NominatedOutput, entry), name)
    if not outputs:
        raise ValueError("Missing nominated outputs")
    return outputs


@register(
    OS.CISCO_IOSXE,
    r"show network-clocks synchronization interface "
    rf"(?P<interface>(?!.*\|){INTERFACE_ARGUMENT})",
    doc_template="show network-clocks synchronization interface <interface>",
)
class ShowNetworkClocksSynchronizationInterfaceParser(
    BaseParser[
        ShowNetworkClocksSynchronizationInterfaceResult,
        "ShowNetworkClocksSynchronizationInterfaceResultWithNulls",
    ]
):
    """Parse show network-clocks synchronization interface <interface>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowNetworkClocksSynchronizationInterfaceResult:
        """Read the CLI output."""
        rows = Lines(
            output,
            rf"show network-clocks synchronization interface {INTERFACE_ARGUMENT}",
        )
        name = interface(rows.expect(INTERFACE_NAME)[0])
        rows.expect(SEPARATOR_DASH)
        entry: dict[str, object] = {}
        while rows.rows and rows.next_line != "Nominated Outputs:":
            read_field(entry, _FIELDS, rows.rows.popleft())
        if rows.take("Nominated Outputs:"):
            entry["nominated_outputs"] = _outputs(rows)
        if not entry:
            raise ValueError(f"Missing clock interface data for {name}")
        return {"interfaces": {name: cast(ClockInterface, entry)}}
