"""Parse IOS-XE show flow record output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._command_output import command_body
from ._fields import named_blocks, read_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_flow_record import ShowFlowRecordResultWithNulls

RecordName = Annotated[str, SchemaDoc("Flow record name.")]


class FlowRecord(TypedDict):
    """Record parameters and ordered match and collect directives."""

    description: NotRequired[str]
    number_of_users: NotRequired[int]
    total_field_space_bytes: NotRequired[int]
    fields: NotRequired[list[str]]


class ShowFlowRecordResult(TypedDict):
    """Flow records by name."""

    records: dict[RecordName, FlowRecord]


_LABELS = {
    "Description": "description",
    "No. of users": "number_of_users",
    "Total field space": "total_field_space_bytes",
}


def _record(lines: list[str]) -> FlowRecord:
    index = lines.index("Fields:") if "Fields:" in lines else len(lines)
    fields = read_fields(
        lines[:index],
        _LABELS,
        {"number_of_users", "total_field_space_bytes"},
        strict=True,
        units={"total_field_space_bytes": "bytes"},
    )
    record = cast(FlowRecord, fields)
    if index < len(lines):
        record["fields"] = lines[index + 1 :]
        for field in record["fields"]:
            if not re.fullmatch(r"(?:match|collect)\s+.+", field):
                raise ValueError(f"Invalid flow field: {field}")
    if not record:
        raise ValueError("Empty flow record")
    return record


@register(
    OS.CISCO_IOSXE,
    r"show flow record (?P<name>[^\s|]+)",
    doc_template="show flow record <name>",
)
@register(OS.CISCO_IOSXE, "show flow record")
class ShowFlowRecordParser(
    BaseParser[ShowFlowRecordResult, "ShowFlowRecordResultWithNulls"]
):
    """Parse show flow record."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowFlowRecordResult:
        """Extract the reported values."""
        output = command_body(output, r"show flow record(?: [^\s|]+)?")
        blocks = named_blocks(output.splitlines(), re.compile(r"flow record (.+):"))
        return {"records": {name: _record(lines) for name, lines in blocks.items()}}
