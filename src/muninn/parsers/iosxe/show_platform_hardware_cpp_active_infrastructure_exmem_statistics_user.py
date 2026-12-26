"""Parse IOS-XE CPP external memory allocations."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._evpn import cells
from ._fields import add, blocks, cli_lines
from ._qfp_datapath import count_fields
from ._security import NUMBER, Lines
from .show_platform_hardware_qfp_active_infrastructure_exmem_statistics import (
    MEMORY_TYPE,
    MemoryName,
    QfpId,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_cpp_active_infrastructure_exmem_statistics_user import (  # noqa: E501
        ShowCppExmemStatisticsUserResultWithNulls,
    )

UserName = Annotated[str, SchemaDoc("External memory user name.")]


class Allocation(TypedDict, total=False):
    """Allocation count and byte totals."""

    allocations: int
    bytes_alloc: int
    bytes_total: int


class ShowCppExmemStatisticsUserResult(TypedDict):
    """Users by QFP and memory type, merging successive pages."""

    qfps: dict[QfpId, dict[MemoryName, dict[UserName, Allocation]]]


@register(
    OS.CISCO_IOSXE,
    "show platform hardware cpp active infrastructure exmem statistics user",
)
class ShowCppExmemStatisticsUserParser(
    BaseParser[
        ShowCppExmemStatisticsUserResult, "ShowCppExmemStatisticsUserResultWithNulls"
    ]
):
    """Parse CPP external memory allocations."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowCppExmemStatisticsUserResult:
        """Read CPP external memory allocations."""
        result = ShowCppExmemStatisticsUserResult(qfps={})
        for header, body in blocks(cli_lines(output, aligned=True), MEMORY_TYPE):
            users = result["qfps"].setdefault(header[2], {}).setdefault(header[1], {})
            lines = Lines.from_rows(body)
            heading = lines.expect(
                r"\s*(Allocations)\s+(Bytes-Alloc)\s+(Bytes-Total)\s+(User-Name)"
            )
            starts = [0, heading.start(2), heading.start(3), heading.start(4)]
            lines.expect(r"\s*-+")
            if not lines.rows:
                raise ValueError(f"Missing allocation rows: {header[0]}")
            while lines.rows:
                line = lines.rows.popleft()
                values = cells(line, starts)
                if values[-1] and any(values[:-1]) and not all(values):
                    line = " ".join(v or "-" for v in values)
                row = re.fullmatch(rf"\s*{NUMBER}\s+{NUMBER}\s+{NUMBER}\s+(.+)", line)
                if not row:
                    raise ValueError(f"Invalid memory allocation: {line}")
                entry = cast(
                    Allocation,
                    count_fields(
                        row.groups()[:3], "allocations", "bytes_alloc", "bytes_total"
                    ),
                )
                add(users, row[4], entry, row[0])
        if not result["qfps"]:
            raise ValueError("Missing memory users")
        return result
