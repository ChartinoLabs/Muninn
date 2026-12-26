"""Parse Cisco ASA ``show resource usage``."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.parsers.iosxe._fields import CELL
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_resource_usage import (
        ShowResourceUsageResultWithNulls,
    )

ResourceName = Annotated[str, SchemaDoc("Resource including any [rate] qualifier.")]
ContextName = Annotated[str, SchemaDoc("Security context name.")]


class ResourceUsage(TypedDict, total=False):
    """Usage counters for a resource."""

    current: int
    peak: int
    limit: int | str
    denied: int


class ShowResourceUsageResult(TypedDict):
    """Resources by security context."""

    contexts: dict[ContextName, dict[ResourceName, ResourceUsage]]


_ROW = re.compile(rf"(.+?)\s+({NUMBER})\s+({NUMBER})\s+({CELL})\s+({NUMBER})\s+(\S+)")
_LEGEND = (
    "S = System: Combined context limits exceed the system limit; "
    "the system limit is shown"
)


def _usage(current: str, peak: str, limit: str, denied: str) -> ResourceUsage:
    entry = ResourceUsage()
    if not is_unset(current):
        entry["current"] = int(current)
    if not is_unset(peak):
        entry["peak"] = int(peak)
    if not is_unset(denied):
        entry["denied"] = int(denied)
    if not is_unset(limit):
        entry["limit"] = int(limit) if limit.isdecimal() else limit
    return entry


@register(OS.CISCO_ASA, "show resource usage")
class ShowResourceUsageParser(
    BaseParser[ShowResourceUsageResult, "ShowResourceUsageResultWithNulls"]
):
    """Parser for Cisco ASA ``show resource usage``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowResourceUsageResult:
        """Parse ``show resource usage`` CLI output."""
        contexts: dict[str, dict[str, ResourceUsage]] = {}
        for line in cli_lines(output):
            if (
                line.split() == "Resource Current Peak Limit Denied Context".split()
                or line == _LEGEND
            ):
                continue
            if not (m := _ROW.fullmatch(line)):
                raise ValueError(f"Invalid resource row: {line}")
            resource, current, peak, limit, denied, context = m.groups()
            entries = contexts.setdefault(context, {})
            if resource in entries:
                raise ValueError(f"Repeated resource: {line}")
            entries[resource] = _usage(current, peak, limit, denied)
        if not contexts:
            raise ValueError("No resource usage found")
        return {"contexts": contexts}
