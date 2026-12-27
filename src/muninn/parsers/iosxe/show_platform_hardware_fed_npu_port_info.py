"""Parse IOS-XE FED NPU port debug states."""

import re
from typing import (
    TYPE_CHECKING,
    ClassVar,
    TypedDict,
    cast,
    get_type_hints,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_asic import SWITCH
from muninn.parsers.iosxe._fed_ifm import scalar
from muninn.parsers.iosxe._fields import (
    add,
    cli_lines,
    counter_value,
    is_placeholder,
)
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_npu_port_info import (
        ShowFedNpuPortInfoResultWithNulls,
    )


class Software(TypedDict, total=False):
    """Software port debug state."""

    slot_port: str
    speed: str
    active: bool
    xcvr_presence: str
    admin: str
    disabled: bool
    link_state: str
    init_done: bool
    xcvr_type: int | str
    breakout: str
    delete_mask: str
    led_state: str
    breakout_progress: int | str
    breakout_mode: int | str
    maximum_subports: int
    port_group_cfg: int | str
    port_group_mode: int | str
    flow_control_mode: str
    tx_rx_bytes_approx_delta: int


class Led(TypedDict, total=False):
    """Port LED indicators."""

    slot_port: str
    suspended: bool
    stp_blocked: bool
    txrx_error: bool
    txrx_active: bool


class ShowFedNpuPortInfoResult(TypedDict, total=False):
    """Port debug sections and line card counts."""

    sw_port_debug_states: Software
    led_port_debug_states: Led
    lc_present: bool | int
    outstanding_ports_to_be_deleted: int
    total_failed_deleted_ports: int
    lc_swap_port_count: int


def _yes_no(value: str, line: str) -> bool | None:
    if is_placeholder(value):
        return None
    if value.lower() not in {"yes", "no"}:
        raise ValueError(f"Invalid yes/no flag: {line}")
    return value.lower() == "yes"


def _debug(lines: Lines, schema: type) -> dict:
    fields: dict = {}
    kinds = get_type_hints(schema)
    lines.expect(r"\|-+\|")
    while not lines.take(r"\|-+\|"):
        match = lines.expect(r"\|\s*(.+?)\s*\|\s*(.*)")
        key = re.sub(r"[ /]+", "_", match[1].lower())
        value = match[2]
        if match[1] == "Tx-Rx bytes (~delta)":
            key = "tx_rx_bytes_approx_delta"
            value = value.removeprefix("~")
        parsed = (
            _yes_no(value, match[0])
            if kinds.get(key) is bool
            else scalar(schema, key, value, match[0])
        )
        add(fields, key, parsed, match[0])
    if not fields:
        raise ValueError("Missing port debug fields")
    return {k: v for k, v in fields.items() if v is not None}


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"npu slot 1 port (?P<port_num>\d+) port-info",
    doc_template=(
        "show platform hardware fed switch <switch> npu slot 1 port "
        "<port-num> port-info"
    ),
)
class ShowFedNpuPortInfoParser(
    BaseParser[ShowFedNpuPortInfoResult, "ShowFedNpuPortInfoResultWithNulls"]
):
    """Parse FED NPU port debug states."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedNpuPortInfoResult:
        """Read NPU port debug states."""
        lines = Lines.from_rows(cli_lines(output))
        lines.take(r"-+ Display L1 port debug info-+")
        result: dict = {}
        while lines.take(r"\|-+\|"):
            heading = lines.expect(r"\|\s*(SW|LED) port debug states\s*\|")
            schema = Software if heading[1] == "SW" else Led
            add(
                result,
                heading[1].lower() + "_port_debug_states",
                _debug(lines, schema),
                heading[0],
            )
        if not result:
            raise ValueError(f"Expected port debug states: {lines.next_line}")
        while lines.rows:
            match = lines.expect(
                r"(LC present|Outstanding ports to be deleted|"
                r"Total failed deleted ports|LC Swap port count):?\s+(.+)"
            )
            key = match[1].lower().replace(" ", "_")
            value = match[2]
            if key == "lc_present" and not is_placeholder(value):
                add(
                    result,
                    key,
                    int(value) if value.isdecimal() else _yes_no(value, match[0]),
                    match[0],
                )
            else:
                add(result, key, counter_value(value, match[0]), match[0])
        return cast(
            ShowFedNpuPortInfoResult, {k: v for k, v in result.items() if v is not None}
        )
