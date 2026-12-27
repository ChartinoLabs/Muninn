"""Parse IOS-XE WDAVC flows and segments."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_punt import HEX, report, values
from ._fields import add, counter_value, is_placeholder, number_fields
from ._qfp_fields import flag
from ._security import CELL, NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_wdavc_flows import (
        ShowPlatformSoftwareFedWdavcFlowsResultWithNulls,
    )

FlowIndex = Annotated[str, SchemaDoc("WDAVC flow index.")]
SegmentIndex = Annotated[str, SchemaDoc("Segment index within the flow.")]


class Segment(TypedDict, total=False):
    """WDAVC segment interfaces, flags, and counters."""

    if_id: str
    opposite_if: str
    direction: str
    dop_id: str
    nfl_handle: str
    nfl_state: str
    tcp_flags: str
    dot1q_vlan: int
    bps_pending: int
    app_pending: int
    first_timestamp: int
    last_timestamp: int
    bytes: int
    packets: int
    fif_direction: bool | str
    seen: bool | str
    is_set: bool | str


class Flow(TypedDict, total=False):
    """WDAVC endpoints, application, flags, and optional details."""

    ip1: str
    ip2: str
    l3_protocol: str
    l4_protocol: str
    vrf_vlan: str
    timeout_hl: str
    app_name: str
    tuple_type: str
    flow_type: str
    clients_allow_bypass: str
    port1: int
    port2: int
    timeout_seconds: int
    packets: int
    bypass_packets: int
    is_fif_swapped: bool | str
    bypass: bool | str
    final: bool | str
    magic: str
    ft_instance: str
    timer: str
    flags: str
    vis_app_id: str
    sgt1: str
    sgt2: str
    msg_ref_count: int
    segments: dict[SegmentIndex, Segment]


class ShowPlatformSoftwareFedWdavcFlowsResult(TypedDict):
    """Current flow count, watermark, and indexed flows."""

    current_flows: NotRequired[int]
    watermark: NotRequired[int]
    flows: dict[FlowIndex, Flow]


_HEADER = (
    "IX|IP1|IP2|PORT1|PORT2|L3|L4|VRF|TIMEOUT|APP|TUPLE|FLOW|IS FIF|CLIENTS|"
    "BYPASS|FINAL|#PKTS|BYPASS|"
)
_SUBHEADER = "|||||PROTO|PROTO|VLAN|SEC HL|NAME|TYPE|TYPE|SWAPPED|ALLW BP||||PKT|"
_SEGMENT_HEADER = (
    "SEG IDX|I/F ID|OPST I/F|SEG DIR|.1Q VLAN|FIF DIR|SEEN|Is SET|DOP ID|"
    "NFL HDL ST|BPS PND|APP PND|FRST TS|LAST TS|BYTES|PKTS|TCP FLGS|"
)
_DETAIL = (
    rf"magic (?P<magic>{HEX}) ft inst (?P<ft_instance>{HEX}) "
    rf"timer (?P<timer>{HEX}) msg ref_cnt (?P<msg_ref_count>\S+) "
    rf"flags (?P<flags>{HEX}) vis appid (?P<vis_app_id>\S+) "
    r"sgt1 (?P<sgt1>\S+) sgt2 (?P<sgt2>\S+)"
)
_FLOW = (
    "ip1",
    "ip2",
    "port1",
    "port2",
    "l3_protocol",
    "l4_protocol",
    "vrf_vlan",
    "timeout_seconds",
    "timeout_hl",
    "app_name",
    "tuple_type",
    "flow_type",
    "is_fif_swapped",
    "clients_allow_bypass",
    "bypass",
    "final",
    "packets",
    "bypass_packets",
)
_SEGMENT = (
    "if_id",
    "opposite_if",
    "direction",
    "dot1q_vlan",
    "fif_direction",
    "seen",
    "is_set",
    "dop_id",
    "nfl_handle",
    "nfl_state",
    "bps_pending",
    "app_pending",
    "first_timestamp",
    "last_timestamp",
    "bytes",
    "packets",
    "tcp_flags",
)
_NUMBERS = {
    "port1",
    "port2",
    "timeout_seconds",
    "packets",
    "bypass_packets",
    "dot1q_vlan",
    "bps_pending",
    "app_pending",
    "first_timestamp",
    "last_timestamp",
    "bytes",
}
_FLAGS = {"is_fif_swapped", "bypass", "final", "fif_direction", "seen", "is_set"}


def _heading(lines: Lines, expected: str) -> None:
    row = lines.expect(r".+")
    if "|".join(" ".join(cell.split()) for cell in row[0].split("|")) != expected:
        raise ValueError(f"Invalid WDAVC heading: {row[0]}")


def _pair(cell: str) -> list[str]:
    """A shared timeout or handle cell may contain only its status."""
    parts = CELL.findall(cell)
    if not parts:
        return ["", ""]
    if len(parts) == 1:
        return ["", parts[0]] if cell.startswith(" ") else [parts[0], ""]
    return parts


def _entry(
    line: str, names: tuple[str, ...], pair: int
) -> tuple[str, dict[str, object]]:
    raw = line.split("|")
    cells = [cell.strip() for cell in raw]
    if len(cells) != len(names) + 1 or cells[-1] or not cells[0].isdecimal():
        raise ValueError(f"Invalid WDAVC row: {line}")
    index = cells.pop(0)
    cells.pop()
    # Timeout and NFL handle share their columns with state indicators.
    cells[pair : pair + 1] = _pair(raw[pair + 1])
    if len(cells) != len(names):
        raise ValueError(f"Invalid WDAVC column pair: {line}")
    result: dict[str, object] = {}
    for name, value in zip(names, cells, strict=True):
        if is_placeholder(value) or value == "----":
            continue
        if name in _NUMBERS:
            result[name] = counter_value(value, line)
        elif name in _FLAGS:
            result[name] = flag(value)
        else:
            result[name] = value
    return index, result


def _segments(lines: Lines) -> dict[str, Segment]:
    _heading(lines, _SEGMENT_HEADER)
    segments: dict[str, Segment] = {}
    while lines.rows and lines.next_line.count("|") == 17:
        line = lines.rows.popleft()
        index, fields = _entry(line, _SEGMENT, 8)
        add(segments, index, cast(Segment, fields), line)
    if not segments:
        raise ValueError(f"Missing WDAVC segments at {lines.next_line}")
    return segments


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) wdavc flows",
    doc_template="show platform software fed switch <switch> wdavc flows",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) wdavc "
    r"function wdavc_ft_show_all_flows_seg_ui",
    doc_template=(
        "show platform software fed switch <switch> wdavc function "
        "wdavc_ft_show_all_flows_seg_ui"
    ),
)
class ShowPlatformSoftwareFedWdavcFlowsParser(
    BaseParser[
        ShowPlatformSoftwareFedWdavcFlowsResult,
        "ShowPlatformSoftwareFedWdavcFlowsResultWithNulls",
    ]
):
    """Parse WDAVC flows and segments."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedWdavcFlowsResult:
        """Read WDAVC flows and segments."""
        lines = report(output)
        counts = lines.expect(rf"CurrFlows={NUMBER}, Watermark={NUMBER}")
        _heading(lines, _HEADER)
        _heading(lines, _SUBHEADER)
        result = cast(
            ShowPlatformSoftwareFedWdavcFlowsResult,
            {"flows": {}, **number_fields(counts, "current_flows", "watermark")},
        )
        while lines.rows:
            line = lines.rows.popleft()
            index, fields = _entry(line, _FLOW, 7)
            if extra := lines.take(_DETAIL):
                fields.update(values(extra, "msg_ref_count"))
            if lines.next_line.startswith("SEG IDX"):
                fields["segments"] = _segments(lines)
            add(result["flows"], index, cast(Flow, fields), line)
        return result
