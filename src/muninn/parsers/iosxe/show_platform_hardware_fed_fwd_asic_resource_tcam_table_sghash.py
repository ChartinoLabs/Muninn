"""Parse IOS-XE FED SG-ACL matrix cells."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NotRequired,
    TypedDict,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fed_asic import SWITCH, table
from muninn.parsers.iosxe._fed_ifm import entry
from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    cli_lines,
    named_blocks,
    sparse_row,
)
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_resource_tcam_table_sghash import (  # noqa: E501
        ShowFedAsicSgMatrixResultWithNulls,
    )


Device = Annotated[str, SchemaDoc("Matrix device ID.")]
SourceTag = Annotated[str, SchemaDoc("Source security group tag.")]
DestinationTag = Annotated[str, SchemaDoc("Destination security group tag.")]
Version = Annotated[str, SchemaDoc("IP version.")]


class Cell(TypedDict):
    """Serial number and access control for one matrix cell."""

    s_no: int
    monitor_mode: NotRequired[int | str]
    acl_id: NotRequired[str]


class Matrix(TypedDict):
    """Reported total and the cells displayed by the query."""

    total_entries: NotRequired[int]
    cells: dict[SourceTag, dict[DestinationTag, dict[Version, Cell]]]


class ShowFedAsicSgMatrixResult(TypedDict):
    """Matrices by device ID, source tag, destination tag, and IP version."""

    devices: dict[Device, Matrix]


def _matrix(body: list[str]) -> Matrix:
    lines = Lines.from_rows(body)
    total = lines.number(rf"Total Entries:\s*({NUMBER})")
    matrix = Matrix(cells={})
    if total is not None:
        matrix["total_entries"] = total
    for line in table(list(lines.rows), "S_NO SGT DGT Monitor Mode ACL_ID IP_version"):
        row = re.fullmatch(
            rf"(\d+)\s+(\d+)\s+(\d+)\s+({CELL})\s+({NUMBER})\s+(\S+)",
            sparse_row(line, (7, 18, 34, 50, 61)),
        )
        if not row:
            raise ValueError(f"Invalid SG-ACL cell: {line}")
        versions = matrix["cells"].setdefault(row[2], {}).setdefault(row[3], {})
        cell = entry(Cell, "s_no monitor_mode acl_id", [row[1], row[4], row[5]], line)
        add(versions, row[6], cell, line)
    return matrix


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed switch (?P<switch>active|standby|\d+) "
    r"fwd-asic resource tcam table sghash asic_no all",
    doc_template="show platform hardware fed switch <switch> fwd-asic resource tcam "
    "table sghash asic_no all",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"fwd-asic resource tcam table sghash all",
    doc_template=(
        "show platform hardware fed switch <switch> fwd-asic resource tcam "
        "table sghash all"
    ),
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"fwd-asic resource tcam table sghash asic_no (?P<asic_no>\d+)",
    doc_template=(
        "show platform hardware fed switch <switch> fwd-asic resource tcam "
        "table sghash asic_no <asic-no>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"fwd-asic insight sgmatrix\((?P<max_asic>[^()|\s]+)\)",
    doc_template=(
        "show platform hardware fed switch <switch> fwd-asic insight "
        "sgmatrix(<max-asic>)"
    ),
)
class ShowFedAsicSgMatrixParser(
    BaseParser[ShowFedAsicSgMatrixResult, "ShowFedAsicSgMatrixResultWithNulls"]
):
    """Parse FED SG-ACL matrix cells."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedAsicSgMatrixResult:
        """Read SG-ACL matrix cells."""
        lines = Lines.from_rows(cli_lines(output))
        lines.take(r"-+ List of all SG-ACL Matrix Cells from All Asics -+")
        header = re.compile(r"-+ List of SG-ACL Matrix Cells for Device ID = (\d+) -+")
        devices = named_blocks(lines.rows, header)
        return {"devices": {key: _matrix(body) for key, body in devices.items()}}
