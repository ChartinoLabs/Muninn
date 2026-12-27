"""Parse IOS-XE FED ASIC resource and rewrite utilization."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    TypeAlias,
    TypedDict,
    cast,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_asic import MODE, SWITCH, Asic, readings, rows, table
from muninn.parsers.iosxe._fed_ifm import entry
from muninn.parsers.iosxe._fields import (
    add,
    blocks,
    named_blocks,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_resource_utilization import (  # noqa: E501
        ShowFedAsicResourceUtilizationResultWithNulls,
    )


Resource = Annotated[str, SchemaDoc("Resource name or rewrite data label.")]
Scope = Annotated[
    str, SchemaDoc("Slice, slice pair, slice/IFG, or device ID as printed.")
]


class Allocation(TypedDict, total=False):
    """Allocated and free entries."""

    allocated: int
    free: int


class AsicUtilization(TypedDict):
    """Allocations by ASIC instance and resource."""

    asics: dict[Asic, dict[Resource, Allocation]]


class Usage(TypedDict, total=False):
    """Utilized and total entries."""

    utilized: int
    total: int


class ScopeUsage(TypedDict):
    """Resource usage at one scope, including rows without a unique name."""

    resources: dict[Resource, list[Usage]]


class ScopedUtilization(TypedDict, total=False):
    """Resource tables by scope."""

    slices: dict[Scope, ScopeUsage]
    slice_pairs: dict[Scope, ScopeUsage]
    slice_ifg_ids: dict[Scope, ScopeUsage]
    devices: dict[Scope, ScopeUsage]


ShowFedAsicResourceUtilizationResult: TypeAlias = AsicUtilization | ScopedUtilization

_SCOPES = {
    "Slice": ("slices", r"s-\d+"),
    "Slice Pair": ("slice_pairs", r"p-\d+"),
    "Slice/IFG-id": ("slice_ifg_ids", r"i-\d+/\d+"),
    "Device": ("devices", r"d-\d+"),
}


def _scoped(lines: list[str]) -> ScopedUtilization:
    result: dict[str, dict[str, ScopeUsage]] = {}
    for header, body in blocks(lines, r"Resource\s+(.+?)\s+Utilized\s+Total"):
        scope = " ".join(header[1].split())
        if scope not in _SCOPES or not body:
            raise ValueError(f"Invalid resource section: {header[0]}")
        key, pattern = _SCOPES[scope]
        groups: dict[str, ScopeUsage] = {}
        add(result, key, groups, header[0])
        for line in body:
            row = re.fullmatch(rf"(.+?)\s+({pattern})\s+(.+)", line)
            if not row:
                raise ValueError(f"Invalid scoped resource: {line}")
            end = {"slices": 54, "slice_pairs": 62}.get(key, 52)
            values = readings(line, row.start(3), (end, end + 9))
            usage = entry(Usage, "utilized total", values, line)
            group = groups.setdefault(row[2], ScopeUsage(resources={}))
            group["resources"].setdefault(row[1], []).append(usage)
    return cast(ScopedUtilization, result)


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"fwd-asic resource utilization",
    doc_template=(
        "show platform hardware fed switch <switch> fwd-asic resource utilization"
    ),
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"fwd-asic resource utilization",
    doc_template="show platform hardware fed <mode> fwd-asic resource utilization",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"fwd-asic resource rewrite utilization",
    doc_template=(
        "show platform hardware fed switch <switch> fwd-asic resource "
        "rewrite utilization"
    ),
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"fwd-asic resource rewrite utilization",
    doc_template=(
        "show platform hardware fed <mode> fwd-asic resource rewrite utilization"
    ),
)
class ShowFedAsicResourceUtilizationParser(
    BaseParser[
        ShowFedAsicResourceUtilizationResult,
        "ShowFedAsicResourceUtilizationResultWithNulls",
    ]
):
    """Parse FED ASIC resource and rewrite utilization."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowFedAsicResourceUtilizationResult:
        """Read ASIC resource and rewrite utilization."""
        lines = rows(output)
        if lines and re.fullmatch(r"Resource\s+.+?\s+Utilized\s+Total", lines[0]):
            return _scoped(lines)
        sections = named_blocks(
            lines, re.compile(r"Resource Info for ASIC Instance:\s*(\d+)")
        )
        asics: dict[str, dict[str, Allocation]] = {}
        for asic, body in sections.items():
            heading = (
                "Rewrite Data"
                if body and body[0].startswith("Rewrite")
                else "Resource Name"
            )
            ends = (43, 55) if heading == "Rewrite Data" else (30, 42)
            resources: dict[str, Allocation] = {}
            for line in table(body, heading + " Allocated Free"):
                row = re.fullmatch(r"(\S+)\s+(.+)", line)
                if not row:
                    raise ValueError(f"Invalid ASIC resource: {line}")
                add(
                    resources,
                    row[1],
                    entry(
                        Allocation,
                        "allocated free",
                        readings(line, row.start(2), ends),
                        line,
                    ),
                    line,
                )
            asics[asic] = resources
        return AsicUtilization(asics=asics)
