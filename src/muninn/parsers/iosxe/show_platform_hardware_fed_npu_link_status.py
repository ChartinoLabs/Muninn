"""Parse IOS-XE FED NPU port link status."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    TypedDict,
    cast,
    get_type_hints,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._ethernet_controller import Diagnostic, diagnostic
from muninn.parsers.iosxe._fed_asic import SWITCH
from muninn.parsers.iosxe._fed_ifm import scalar
from muninn.parsers.iosxe._fields import (
    add,
    cli_lines,
    counter_value,
    is_placeholder,
)
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe.show_controllers_ethernet_controller_link_status import (
    Autoneg,
    CounterLabel,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_npu_link_status import (
        ShowFedNpuLinkStatusResultWithNulls,
    )


State = Annotated[str, SchemaDoc("MAC port state label.")]


class Port(TypedDict, total=False):
    """Link readings and MAC or MPP port details."""

    link_state: int | str
    pcs_status: int | str
    high_ber: int | str
    am_lock: list[bool]
    mac_pcs_lanes: list[int]
    get_link_management_enabled: bool
    get_serdes_continuous_tuning_enabled: bool
    get_tune_status: bool
    get_an_enabled: bool
    get_loopback_mode: str
    get_state: str
    get_speed: str
    states: dict[State, list[int]]


class ShowFedNpuLinkStatusResult(TypedDict, total=False):
    """Port status with optional negotiation, counters, and diagnostic result."""

    mpp_port_details: Port
    mac_port_details: Port
    autoneg_details: Autoneg
    autoneg_status: Autoneg
    mib_counters: dict[CounterLabel, int]
    final_status: Port
    diagnostic: Diagnostic


def _states(line: str) -> dict[str, list[int]]:
    states: dict[str, list[int]] = {}
    for item in line.rstrip(",").split(","):
        if not (match := re.fullmatch(rf"\s*(\S+)\(({NUMBER})\)", item)):
            raise ValueError(f"Invalid MAC states: {line}")
        if (count := counter_value(match[2], line)) is not None:
            states.setdefault(match[1], []).append(count)
    return states


def _setting(name: str, value: str, line: str) -> dict:
    if get_type_hints(Port).get(name) is bool:
        if is_placeholder(value):
            return {name: None}
        if value.lower() not in {"true", "false"}:
            raise ValueError(f"Invalid link flag: {line}")
        return {name: value.lower() == "true"}
    if name == "get_loopback_mode" and value == "NONE":
        return {name: value}
    return {name: scalar(Port, name, value, line)}


def _detail(line: str) -> dict:
    if match := re.fullmatch(
        r"link_state:\s*(.+?)\s+pcs_status:\s*(.+?)\s+high_ber:\s*(.+)", line
    ):
        return {
            key: scalar(Port, key, value, line)
            for key, value in zip(
                ("link_state", "pcs_status", "high_ber"), match.groups(), strict=True
            )
        }
    if match := re.fullmatch(r"(am_lock|mac_pcs_lanes)\s*=\s*\{([^{}]*)\}", line):
        values = match[2].rstrip(",").split(",")
        if match[1] == "am_lock":
            if not all(v.strip() in {"T", "F"} for v in values):
                raise ValueError(f"Invalid AM lock: {line}")
            return {"am_lock": [v.strip() == "T" for v in values]}
        if not all(v.strip().isdecimal() for v in values):
            raise ValueError(f"Invalid MAC lanes: {line}")
        return {"mac_pcs_lanes": [int(v) for v in values]}
    if match := re.fullmatch(r"(get_\w+)\s*=\s*(.+)", line):
        return _setting(match[1], match[2], line)
    return {"states": _states(line)}


def _port(lines: Lines) -> Port:
    fields: dict = {}
    while lines.rows and lines.next_line not in {
        "Autoneg Details",
        "Autoneg Status",
        "MIB counters",
    }:
        if "states" in fields and lines.next_line.startswith("link_state:"):
            break
        line = lines.rows.popleft()
        for key, value in _detail(line).items():
            add(fields, key, value, line)
    if not fields:
        raise ValueError("Missing port details")
    return cast(Port, {k: v for k, v in fields.items() if v is not None})


def _autoneg(lines: Lines) -> Autoneg:
    result: dict = {}
    while lines.rows and lines.next_line not in {"Autoneg Status", "MIB counters"}:
        if lines.next_line.startswith("link_state:"):
            break
        row = lines.expect(r"(\w+):\s*(.*)")
        key = row[1].lower()
        add(result, key, scalar(Autoneg, key, row[2], row[0]), row[0])
    return cast(Autoneg, {k: v for k, v in result.items() if v is not None})


def _counters(lines: Lines) -> dict[str, int]:
    counts: dict[str, int | None] = {}
    while lines.rows and not lines.next_line.startswith("link_state:"):
        match = lines.expect(r"((?:TX|RX) .+)\s*:\s*(\S+|not set)")
        add(counts, match[1].rstrip(), counter_value(match[2], match[0]), match[0])
    return {k: v for k, v in counts.items() if v is not None}


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"npu slot 1 port (?P<port_num>\d+) link_status",
    doc_template=(
        "show platform hardware fed switch <switch> npu slot 1 port "
        "<port-num> link_status"
    ),
)
class ShowFedNpuLinkStatusParser(
    BaseParser[ShowFedNpuLinkStatusResult, "ShowFedNpuLinkStatusResultWithNulls"]
):
    """Parse FED NPU port link status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedNpuLinkStatusResult:
        """Read NPU port link status."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect(r"\*+ LINK STATUS \*+")
        result = ShowFedNpuLinkStatusResult()
        if lines.rows and lines.rows[-1].startswith("Port ="):
            result["diagnostic"] = diagnostic(lines.rows.pop())
        if lines.take("MPP PORT DETAILS"):
            result["mpp_port_details"] = _port(lines)
        else:
            lines.expect("MAC PORT DETAILS")
            result["mac_port_details"] = _port(lines)
        if lines.take("Autoneg Details"):
            result["autoneg_details"] = _autoneg(lines)
        if lines.take("Autoneg Status"):
            result["autoneg_status"] = _autoneg(lines)
        if lines.take("MIB counters"):
            result["mib_counters"] = _counters(lines)
        if lines.rows:
            result["final_status"] = _port(lines)
        lines.finish()
        return result
