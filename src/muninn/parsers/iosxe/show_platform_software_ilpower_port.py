"""Parse IOS-XE inline power status for a port."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import (
    add,
    cli_lines,
    is_placeholder,
    read_fields,
)
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_ilpower_port import (
        ShowPlatformSoftwareIlpowerPortResultWithNulls,
    )


TimerName = Annotated[str, SchemaDoc("ILP timer name.")]


class IlpPort(TypedDict, total=False):
    """Inline power configuration, detection state, and timers."""

    initialization_done: str
    ilp_supported: str
    ilp_enabled: str
    post: str
    detect_on: str
    pd_detected: str
    pd_class_done: str
    cisco_pd: str
    power_is_on: str
    power_denied: str
    pd_type: str
    pd_class: str
    power_state: str
    current_state: str
    previous_state: str
    requested_power: int
    short: int
    short_cnt: int
    cisco_pd_detect_count: int
    spare_pair_mode: int
    spare_pair_arch: int
    signal_pair_pwr_alloc: int
    spare_pair_power_on: int | str
    pd_power_state: int | str
    timers: dict[TimerName, str]


class ShowPlatformSoftwareIlpowerPortResult(TypedDict):
    """Inline power status by interface."""

    interfaces: dict[InterfaceName, IlpPort]


_LABELS = {
    "Initialization Done": "initialization_done",
    "ILP Supported": "ilp_supported",
    "ILP Enabled": "ilp_enabled",
    "POST": "post",
    "Detect On": "detect_on",
    "PD Detected": "pd_detected",
    "PD Class Done": "pd_class_done",
    "Cisco PD": "cisco_pd",
    "Power is On": "power_is_on",
    "Power Denied": "power_denied",
    "PD Type": "pd_type",
    "PD Class": "pd_class",
    "Power State": "power_state",
    "Current State": "current_state",
    "Previous State": "previous_state",
    "Requested Power": "requested_power",
    "Short": "short",
    "Short Cnt": "short_cnt",
    "Cisco PD Detect Count": "cisco_pd_detect_count",
    "Spare Pair mode": "spare_pair_mode",
    "Spare Pair Arch": "spare_pair_arch",
    "Signal Pair Pwr alloc": "signal_pair_pwr_alloc",
    "Spare Pair Power On": "spare_pair_power_on",
    "PD power state": "pd_power_state",
}
_NUMERIC = {
    "requested_power",
    "short",
    "short_cnt",
    "cisco_pd_detect_count",
    "spare_pair_mode",
    "spare_pair_arch",
    "signal_pair_pwr_alloc",
}


def _port(lines: Lines) -> IlpPort:
    fields: dict[str, str] = {}
    while lines.rows and lines.next_line != "Timer:":
        # These two indicators use column spacing in place of a colon.
        line = lines.rows.popleft()
        field = re.sub(r"^(PD Detected|PD Class Done)(?:\s+|$)", r"\1: ", line)
        if ":" not in field:
            raise ValueError(f"Invalid ILP field: {line}")
        add(fields, " ".join(field.partition(":")[0].split()), field, line)
    values = read_fields(list(fields.values()), _LABELS, _NUMERIC, strict=True)
    for key in ("pd_power_state", "spare_pair_power_on"):
        state = values.get(key)
        if isinstance(state, str) and state.isdecimal():
            values[key] = int(state)
    port = cast(IlpPort, values)
    if lines.take("Timer:"):
        timers: dict[str, str] = {}
        while lines.rows:
            timer = lines.expect(r"([^:]+):\s*(.*)")
            if timer[1].strip() == "Timer":
                raise ValueError(f"Duplicate timer heading: {timer[0]}")
            add(timers, timer[1].strip(), timer[2], timer[0])
        reported = {k: v for k, v in timers.items() if not is_placeholder(v)}
        if reported:
            port["timers"] = reported
    if not port:
        raise ValueError("Missing ILP configuration")
    return port


@register(
    OS.CISCO_IOSXE,
    rf"show platform software ilpower port (?P<interface>(?!.*\|){INTERFACE_ARGUMENT})",
    doc_template="show platform software ilpower port <interface>",
)
class ShowPlatformSoftwareIlpowerPortParser(
    BaseParser[
        ShowPlatformSoftwareIlpowerPortResult,
        "ShowPlatformSoftwareIlpowerPortResultWithNulls",
    ]
):
    """Parse inline power status for a port on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.POE}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareIlpowerPortResult:
        """Read the port name from the ILP heading."""
        lines = Lines.from_rows(cli_lines(output))
        row = lines.expect(r"ILP Port Configuration for interface (\S+)")
        name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
        return {"interfaces": {name: _port(lines)}}
