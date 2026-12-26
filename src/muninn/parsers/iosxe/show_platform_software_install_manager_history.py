"""Parse IOS-XE install manager operation history summaries."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import CELL, add, cli_lines, sparse_row
from ._security import NUMBER, PLACEHOLDER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_install_manager_history import (
        ShowPlatformSoftwareInstallManagerHistoryResultWithNulls,
    )

OperationUuid = Annotated[str, SchemaDoc("Install operation UUID.")]


class Operation(TypedDict):
    """Operation identifiers, outcome, and timing."""

    op_id: NotRequired[int]
    command: NotRequired[str]
    status: NotRequired[str]
    duration: NotRequired[str]
    start_time: NotRequired[str]
    end_time: NotRequired[str]


class ShowPlatformSoftwareInstallManagerHistoryResult(TypedDict):
    """Install history keyed by UUID, since operation IDs repeat."""

    operations: dict[OperationUuid, Operation]


_TIME = rf"(?:\d{{4}}-\d\d-\d\d\s+\d\d:\d\d:\d\d|{PLACEHOLDER})"
_ROW = (
    rf"(\S+)\s+{NUMBER}\s+({CELL})\s+(\S.*?)\s+(\d+:\d\d:\d\d|{PLACEHOLDER})\s+"
    rf"\[\s*({_TIME})?\s+-\s+({_TIME})?\s*\]"
)


def _operation(row: re.Match[str]) -> Operation:
    entry = Operation()
    if row[2]:
        entry["op_id"] = int(row[2])
    if has_value(row[3]):
        entry["command"] = row[3]
    if has_value(row[4]):
        entry["status"] = row[4]
    if has_value(row[5]):
        entry["duration"] = row[5]
    if row[6] and has_value(row[6]):
        entry["start_time"] = row[6]
    if row[7] and has_value(row[7]):
        entry["end_time"] = row[7]
    return entry


@register(
    OS.CISCO_IOSXE,
    "show platform software install-manager chassis active r0 "
    "operation history summary",
)
@register(
    OS.CISCO_IOSXE,
    "show platform software install-manager RP active operation history summary",
)
@register(
    OS.CISCO_IOSXE,
    "show platform software install-manager switch active r0 operation history summary",
)
class ShowPlatformSoftwareInstallManagerHistoryParser(
    BaseParser[
        ShowPlatformSoftwareInstallManagerHistoryResult,
        "ShowPlatformSoftwareInstallManagerHistoryResultWithNulls",
    ]
):
    """Parse install manager operation history summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareInstallManagerHistoryResult:
        """Read the operation table in the order printed."""
        lines = Lines.from_rows(cli_lines(output, aligned=True))
        lines.expect("Operation Summary:")
        lines.expect("-+")
        lines.expect(
            r"\s*uuid\s+op_id\s+command\s+status"
            r"\s+duration\s+\[start time\s+- end time\]"
        )
        lines.expect("-+")
        operations: dict[str, Operation] = {}
        while lines.rows and not lines.take("-+"):
            line = lines.rows.popleft()
            row = re.fullmatch(_ROW, line.strip())
            if not row:
                # The padded layout leaves gaps between the right-aligned fields.
                row = re.fullmatch(_ROW, sparse_row(line, (41, 48, 61, 71, 82)))
            if not row:
                raise ValueError(f"Invalid operation: {line}")
            add(operations, row[1], _operation(row), line)
        lines.finish()
        if not operations:
            raise ValueError("Missing install operations")
        return {"operations": operations}
