"""Parse IOS-XE CPU allocations by plane."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, read_fields
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_cpu_alloc import (
        ShowPlatformSoftwareCpuAllocResultWithNulls,
    )


class ShowPlatformSoftwareCpuAllocResult(TypedDict, total=False):
    """CPU assignments as printed, including ranges and disjoint sets."""

    control_plane: str
    data_plane: str
    service_plane: str
    slow_control_plane: str
    template_used: str


_LABELS = {
    "Control plane cpu alloc": "control_plane",
    "Data plane cpu alloc": "data_plane",
    "Service plane cpu alloc": "service_plane",
    "Slow control plane cpu alloc": "slow_control_plane",
    "Template used": "template_used",
}


@register(OS.CISCO_IOSXE, "show platform software cpu alloc")
class ShowPlatformSoftwareCpuAllocParser(
    BaseParser[
        ShowPlatformSoftwareCpuAllocResult,
        "ShowPlatformSoftwareCpuAllocResultWithNulls",
    ]
):
    """Parse CPU allocations by plane on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareCpuAllocResult:
        """Read the assignments and omit blank allocations."""
        lines = Lines(output, "show platform software cpu alloc")
        lines.expect("CPU alloc information:")
        fields: dict[str, str] = {}
        for line in lines.rows:
            add(fields, " ".join(line.partition(":")[0].split()), line, line)
        values = read_fields(list(fields.values()), _LABELS, set(), strict=True)
        if not values:
            raise ValueError("Missing CPU allocation information")
        return cast(ShowPlatformSoftwareCpuAllocResult, values)
