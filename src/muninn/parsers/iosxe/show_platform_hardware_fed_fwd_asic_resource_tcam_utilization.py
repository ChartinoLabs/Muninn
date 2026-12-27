"""Parse IOS-XE FED TCAM utilization."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    TypeAlias,
    TypedDict,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_asic import MODE, SWITCH, Asic, readings, rows, table
from muninn.parsers.iosxe._fed_ifm import entry
from muninn.parsers.iosxe._fields import (
    add,
    is_placeholder,
    named_blocks,
)
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_resource_tcam_utilization import (  # noqa: E501
        ShowFedAsicTcamUtilizationResultWithNulls,
    )


TableName = Annotated[str, SchemaDoc("CAM table name.")]
Subtype = Annotated[str, SchemaDoc("Table subtype.")]
Direction = Annotated[str, SchemaDoc("Direction code.")]
Slice = Annotated[str, SchemaDoc("Slice number.")]
Resource = Annotated[str, SchemaDoc("TCAM resource name.")]


class CamUsage(TypedDict, total=False):
    """CAM limits and usage, including the protocol breakdown."""

    max: int
    used: int
    used_percent: float
    v4: int
    v6: int
    mpls: int
    other: int


class AsicUtilization(TypedDict):
    """CAM utilization by ASIC, table, subtype, and direction."""

    asics: dict[Asic, dict[TableName, dict[Subtype, dict[Direction, CamUsage]]]]


class SliceUsage(TypedDict, total=False):
    """Used and free entries for a single slice."""

    used: int
    free: int


class SliceUtilization(TypedDict):
    """TCAM utilization by resource and slice number."""

    resources: dict[Resource, dict[Slice, SliceUsage]]


ShowFedAsicTcamUtilizationResult: TypeAlias = AsicUtilization | SliceUtilization


def _slices(lines: Lines) -> SliceUtilization:
    lines.expect(r"\*+Number of TCAM entries shown under Free .+")
    lines.expect(r"\*+change the available TCAM for other features in the same slice")
    header = lines.expect(r"\s*Slice\d+(?:\s+Slice\d+)*")
    slices = re.findall(r"Slice(\d+)", header[0])
    if len(set(slices)) != len(slices):
        raise ValueError(f"Duplicate slice: {header[0]}")
    resources: dict[str, dict[str, SliceUsage]] = {}
    # Each used/free pair spans 13 characters with right-aligned counters.
    ends = tuple(13 * i + end for i in range(len(slices)) for end in (43, 49))
    for line in table(list(lines.rows), "Resource" + " Used Free" * len(slices)):
        row = re.fullmatch(r"(.+? TCAM entries)\s+(.+)", line)
        if not row:
            raise ValueError(f"Invalid TCAM slice row: {line}")
        values = readings(line, row.start(2), ends)
        usage = {
            key: entry(SliceUsage, "used free", values[2 * i : 2 * i + 2], line)
            for i, key in enumerate(slices)
        }
        add(resources, row[1], usage, line)
    return {"resources": resources}


def _usage(values: list[str], line: str) -> CamUsage:
    maximum, used, percent, *counts = values
    usage = entry(CamUsage, "max used v4 v6 mpls other", [maximum, used, *counts], line)
    if not is_placeholder(percent):
        if not re.fullmatch(r"\d+(?:\.\d+)?%", percent):
            raise ValueError(f"Invalid CAM percentage: {line}")
        usage["used_percent"] = float(percent[:-1])
    return usage


def _cam(body: list[str]) -> dict[str, dict[str, dict[str, CamUsage]]]:
    tables: dict[str, dict[str, dict[str, CamUsage]]] = {}
    name = ""
    lines = iter(table(body, "Table Subtype Dir Max Used %Used V4 V6 MPLS Other"))
    column = body[0].index("Subtype")
    data = re.compile(r"(\S+)\s+(\S+)\s+(.+)")
    for line in lines:
        # The VPN label name wraps before "Label" in this layout.
        prefix = ""
        if line.strip().endswith(" Matrix/VPN"):
            prefix, line = line.strip() + " ", next(lines, "")
            if line[:column].strip() != "Label":
                raise ValueError(f"Invalid CAM row: {prefix}{line}")
        label = line[:column].strip()
        row = data.fullmatch(line, column)
        if not row or row.start(2) != body[0].index("Dir"):
            # If the name overflows, the following columns shift together.
            rest = re.match(r".{22,}?\s+|.+?\s{2,}", line.lstrip())
            if not rest:
                raise ValueError(f"Invalid CAM row: {prefix}{line}")
            label = rest[0].strip()
            row = data.fullmatch(line, line.index(label) + rest.end())
        if not row or (not label and (not name or row[1] not in tables[name])):
            raise ValueError(f"Invalid CAM row: {prefix}{line}")
        subtype, direction, _ = row.groups()
        ends = tuple(row.start(2) + 13 + 9 * i for i in range(7))
        if label:
            name = prefix + label
            values = readings(line, row.start(3), ends)
        else:
            values = ["", *readings(line, row.start(3), ends[1:])]
        directions = tables.setdefault(name, {}).setdefault(subtype, {})
        add(directions, direction, _usage(values, line), line)
    return tables


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"fwd-asic resource tcam utilization",
    doc_template=(
        "show platform hardware fed switch <switch> fwd-asic resource tcam utilization"
    ),
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"fwd-asic resource tcam utilization",
    doc_template=(
        "show platform hardware fed <mode> fwd-asic resource tcam utilization"
    ),
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"fwd-asic resource tcam utilization (?P<asic>\d+)",
    doc_template=(
        "show platform hardware fed switch <switch> fwd-asic resource tcam "
        "utilization <asic>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"fwd-asic resource tcam utilization (?P<asic>\d+)",
    doc_template=(
        "show platform hardware fed <mode> fwd-asic resource tcam utilization <asic>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    MODE
    + (
        r"fwd-asic resource tcam utilization (?P<asic>\d+) slice-id "
        r"(?P<slice_id>\d+)"
    ),
    doc_template=(
        "show platform hardware fed <mode> fwd-asic resource tcam "
        "utilization <asic> slice-id <slice-id>"
    ),
)
class ShowFedAsicTcamUtilizationParser(
    BaseParser[
        ShowFedAsicTcamUtilizationResult, "ShowFedAsicTcamUtilizationResultWithNulls"
    ]
):
    """Parse FED TCAM utilization."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowFedAsicTcamUtilizationResult:
        """Read TCAM utilization."""
        lines = Lines.from_rows(rows(output, aligned=True))
        if lines.next_line.startswith("***"):
            return _slices(lines)
        lines.expect(
            r"Codes: EM - Exact_Match, I - Input, O - Output, IO - Input & Output, "
            r"NA - Not(?: Applicable)?"
        )
        sections = named_blocks(
            lines.rows,
            re.compile(r"CAM Utilization for ASIC\s+\[(\d+)\]"),
            keep_spacing=True,
        )
        return AsicUtilization(
            asics={key: _cam(body) for key, body in sections.items()}
        )
