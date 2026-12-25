"""Parse IOS-XE show ethernet service instance summary."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

from ._l2vpn import insert, interface
from ._mpls import NUMBER, MplsLines
from ._service_instance import count_row, service_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ethernet_service_instance_summary import (
        ShowEthernetServiceInstanceSummaryResultWithNulls,
    )


ServiceType = Annotated[str, SchemaDoc("Service type or all for the printed total.")]


class Counts(TypedDict):
    """Service instance totals by state."""

    total: NotRequired[int]
    up: NotRequired[int]
    admin_down: NotRequired[int]
    down: NotRequired[int]
    error_disabled: NotRequired[int]
    unknown: NotRequired[int]
    deleted: NotRequired[int]
    bridge_domain_admin_down: NotRequired[int]


class ShowEthernetServiceInstanceSummaryResult(TypedDict):
    """System and interface counts by service type."""

    system_summary: dict[ServiceType, Counts]
    interfaces: NotRequired[dict[InterfaceName, dict[ServiceType, Counts]]]


_HEADER = r"Total\s+Up\s+AdminDo\s+Down\s+ErrorDi\s+Unknown\s+Deleted\s+BdAdmDo"
_FIELDS = (
    "total",
    "up",
    "admin_down",
    "down",
    "error_disabled",
    "unknown",
    "deleted",
    "bridge_domain_admin_down",
)
_ROW = r"(\S+(?:\s+[^\s\d]\S*)*?)\s+" + r"\s+".join([NUMBER] * len(_FIELDS))


def _summary(lines: MplsLines) -> dict[str, Counts]:
    ends = [m.end() for m in re.finditer(r"\S+", lines.raw)]
    lines.take(_HEADER)
    # The unlabeled service type precedes the eight equal-width counters.
    ends.insert(0, ends[0] - (ends[1] - ends[0]))
    result: dict[str, Counts] = {}
    while lines.line and not lines.line.startswith("Associated interface:"):
        row = count_row(lines, _ROW, ends)
        counts = {
            key: int(value)
            for key, value in zip(_FIELDS, row.groups()[1:], strict=True)
            if value
        }
        insert(result, row[1], cast(Counts, counts), row[0])
    if not result:
        raise ValueError("Missing service counts")
    return result


@register(OS.CISCO_IOSXE, "show ethernet service instance summary")
class ShowEthernetServiceInstanceSummaryParser(
    BaseParser[
        ShowEthernetServiceInstanceSummaryResult,
        "ShowEthernetServiceInstanceSummaryResultWithNulls",
    ]
):
    """Parse show ethernet service instance summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.L2VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowEthernetServiceInstanceSummaryResult:
        """Read show ethernet service instance summary output."""
        lines = service_lines(output)
        lines.take("System summary")
        result = ShowEthernetServiceInstanceSummaryResult(
            system_summary=_summary(lines)
        )
        while lines.line:
            row = lines.take(rf"Associated interface: ({INTERFACE_NAME})")
            insert(
                result.setdefault("interfaces", {}),
                interface(row[1]),
                _summary(lines),
                row[0],
            )
        return result
