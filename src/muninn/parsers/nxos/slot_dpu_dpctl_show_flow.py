"""Parse NX-OS flow summaries and session details."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.parsers.nxos._fields import table_cells
from muninn.parsers.nxos._multicast import aligned
from muninn.parsers.nxos._routing import present, row_fields
from muninn.parsers.nxos._tables import NUMBER, number_or_word
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.slot_dpu_dpctl_show_flow import (
        SlotDpuDpctlShowFlowResultWithNulls,
    )


SessionId = Annotated[str, SchemaDoc("DPU session ID.")]
Handle = Annotated[str, SchemaDoc("Flow handle within the session.")]


class Flow(TypedDict, total=False):
    """One direction of a session."""

    hash32b: str
    src_ip: str
    dst_ip: str
    protocol: int | str
    src_port: int
    dst_port: int
    l2_l3: str
    l2l3_id: str
    role: str
    direction: str
    policy_id: str
    ha_state_sync: int | str


class SlotDpuDpctlShowFlowResult(TypedDict):
    """Active policy, flow count, and optional session details."""

    p4_active_policy_id: NotRequired[str]
    flow_records: NotRequired[int]
    sessions: NotRequired[dict[SessionId, dict[Handle, Flow]]]


_ECHO = (
    r'slot \d+ dpu \d+ (?:quoted "dpctl show flow"'
    r"|dpctl show flow --summary)"
)
_HEADER = (
    "Session Hash32b Handle Src-Ip Dst-Ip Proto Src-Port Dst-Port L2_L3 L2L3_Id "
    "Role Dir Policy-Id HA_State_Sync"
)
_FLOW = re.compile(
    r"(\d+)\s+(?P<hash32b>\S+)\s+(\S+)\s+(?P<src_ip>\S+)\s+(?P<dst_ip>\S+)\s+"
    r"(?P<protocol>\S+)\s+(?P<src_port>\S+)\s+(?P<dst_port>\S+)\s+"
    r"(?P<l2_l3>\S+)\s+(?P<l2l3_id>\S+)\s+(?P<role>\S+)\s+(?P<direction>\S+)\s+"
    r"(?P<policy_id>\S+)\s+(?P<ha_state_sync>\S+)"
)


def _flow_row(row: str, starts: tuple[int, ...]) -> str:
    # Address widths vary. Locate the start of the narrower columns, then
    # use the gap between the two ports to detect an absent protocol.
    if len(row.split()) == len(starts):
        return row
    boundary = (starts[4] + starts[5]) // 2
    tail = list(re.compile(r"\S+").finditer(row, boundary))
    if not tail:
        return row
    base = tail[0].start()
    first = table_cells(row[:base], starts[:5])
    if len(tail) > 1 and tail[1].start() - base == starts[7] - starts[6]:
        base -= starts[6] - starts[5]
    offsets = tuple(i - starts[5] for i in starts[5:])
    return " ".join([*(cell or "-" for cell in first), aligned(row[base:], offsets)])


def _sessions(rows: list[str]) -> dict[str, dict[str, Flow]]:
    if " ".join(rows[0].split()) != _HEADER:
        raise ValueError(f"Expected flow table: {rows[0]}")
    sessions: dict[str, dict[str, Flow]] = {}
    offsets = tuple(m.start() for m in re.finditer(r"\S+", rows[0]))
    for row in rows[1:]:
        if not (m := _FLOW.fullmatch(_flow_row(row, offsets))) or not present(m[3]):
            raise ValueError(f"Invalid flow: {row}")
        flow = cast(
            Flow,
            row_fields(
                m,
                protocol=number_or_word,
                src_port=int,
                dst_port=int,
                ha_state_sync=number_or_word,
            ),
        )
        insert(sessions.setdefault(m[1], {}), m[3], flow, row)
    if not sessions:
        raise ValueError("Missing flow records")
    return sessions


@register(
    OS.CISCO_NXOS,
    r'slot (?P<slot>\d+) dpu (?P<dpu>\d+) quoted "dpctl show flow"',
    doc_template='slot <slot> dpu <dpu> quoted "dpctl show flow"',
)
@register(
    OS.CISCO_NXOS,
    r"slot (?P<slot>\d+) dpu (?P<dpu>\d+) dpctl show flow --summary",
    doc_template="slot <slot> dpu <dpu> dpctl show flow --summary",
)
class SlotDpuDpctlShowFlowParser(
    BaseParser[SlotDpuDpctlShowFlowResult, "SlotDpuDpctlShowFlowResultWithNulls"]
):
    """Parse flow summaries and session details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> SlotDpuDpctlShowFlowResult:
        """Parse the CLI output."""
        rows = [row for row in lines(output, _ECHO) if not re.fullmatch("_+", row)]
        if rows and rows[0] == "Please wait while flows are being fetched...":
            rows.pop(0)
        if not rows or not (
            policy := re.fullmatch(r"P4 active policy ID\s*:\s*(\S+)", rows[0])
        ):
            raise ValueError(f"Missing flow policy: {rows[:1]}")
        if not (
            count := re.fullmatch(rf"No\. of flow records\s*:\s*({NUMBER})", rows[-1])
        ):
            raise ValueError(f"Invalid flow count: {rows[-1]}")
        result: SlotDpuDpctlShowFlowResult = {}
        if present(policy[1]):
            result["p4_active_policy_id"] = policy[1]
        if present(count[1]):
            result["flow_records"] = int(count[1])
        if len(rows) > 2:
            result["sessions"] = _sessions(rows[1:-1])
        if not result:
            raise ValueError("No flow statistics")
        return result
