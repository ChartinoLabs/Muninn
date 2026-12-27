"""Parse IOS-XE FNF hardware flow records."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_punt import HEX, report, values
from ._fields import add
from ._security import PLACEHOLDER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_fnf_flow_record import (
        ShowPlatformSoftwareFedFnfFlowRecordResultWithNulls,
    )

FlowIndex = Annotated[str, SchemaDoc("Hardware flow index.")]
FieldId = Annotated[str, SchemaDoc("Hardware field number.")]


class Field(TypedDict):
    """Named hardware field with its hexadecimal value."""

    name: NotRequired[str]
    value: NotRequired[str]


class Record(TypedDict):
    """Flow match fields, timestamps, and counters."""

    fields: dict[FieldId, Field]
    first_seen: NotRequired[str]
    last_seen: NotRequired[str]
    sys_uptime: NotRequired[str]
    packet_count: NotRequired[str]
    l2_byte_count: NotRequired[str]


class ShowPlatformSoftwareFedFnfFlowRecordResult(TypedDict):
    """Requested range and records by hardware index."""

    num_flows: int
    start_index: int
    asic: str
    records: dict[FlowIndex, Record]


_VALUE = rf"(?:{HEX}|{PLACEHOLDER})"
_FIELD = rf"\{{(\d+),\s*(?P<name>\S+)\s*=\s*(?P<value>{_VALUE})\}}"
_TIMES = (
    rf"FirstSeen = (?P<first_seen>{_VALUE}), LastSeen = "
    rf"(?P<last_seen>{_VALUE}), sysUptime = (?P<sys_uptime>{_VALUE})"
)
_COUNTS = (
    rf"PKT Count = (?P<packet_count>{_VALUE}), "
    rf"L2ByteCount = (?P<l2_byte_count>{_VALUE})"
)


def _record(lines: Lines) -> Record:
    fields: dict[str, Field] = {}
    while row := lines.take(_FIELD):
        add(fields, row[1], cast(Field, values(row)), row[0])
    if not fields:
        raise ValueError(f"Missing flow fields at {lines.next_line}")
    record: dict[str, object] = {"fields": fields}
    for pattern in (_TIMES, _COUNTS):
        if row := lines.take(pattern):
            record.update(values(row))
    return cast(Record, record)


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) fnf "
    r"flow-record asic (?P<asic>\d+) start-index (?P<index>\d+) "
    r"num-flows (?P<flow>\d+)",
    doc_template=(
        "show platform software fed switch <switch> fnf flow-record "
        "asic <asic> start-index <index> num-flows <flow>"
    ),
)
class ShowPlatformSoftwareFedFnfFlowRecordParser(
    BaseParser[
        ShowPlatformSoftwareFedFnfFlowRecordResult,
        "ShowPlatformSoftwareFedFnfFlowRecordResultWithNulls",
    ]
):
    """Parse FNF hardware flow records."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedFnfFlowRecordResult:
        """Read FNF hardware flow records."""
        lines = report(output)
        lines.take(
            r"(?:[\w.-]+[#>]\s*)?sh platform software fed switch \S+ fnf "
            r"flow-record asic \d+ "
            r"start-index \d+ num-flows \d+"
        )
        header = lines.expect(r"(\d+) flows starting at (\d+) for asic (\d+):")
        result = ShowPlatformSoftwareFedFnfFlowRecordResult(
            num_flows=int(header[1]),
            start_index=int(header[2]),
            asic=header[3],
            records={},
        )
        while lines.rows:
            idx = lines.expect(r"Idx (\d+)\s*:")
            add(result["records"], idx[1], _record(lines), idx[0])
        if not result["records"]:
            raise ValueError("Missing FNF records")
        return result
