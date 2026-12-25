"""Parse IOS-XE show ospfv3 summary-prefix output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospfv3 import (
    VALUE,
    insert,
    number_or_text,
    parse_processes,
    reported,
)
from muninn.registry import register
from muninn.schema import AddressFamily, OspfProcessId, Prefix
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ospfv3_summary_prefix import (
        ShowOspfv3SummaryPrefixResultWithNulls,
    )


class SummaryPrefix(TypedDict):
    """Metric and optional external route attributes."""

    metric: NotRequired[int | str]
    external_metric_type: NotRequired[int | str]
    tag: NotRequired[int]


class FamilyEntry(TypedDict):
    """Summary prefixes in one address family."""

    router_id: str
    prefixes: dict[Prefix, SummaryPrefix]


class ProcessEntry(TypedDict):
    """Address families in one OSPFv3 process."""

    address_families: dict[AddressFamily, FamilyEntry]


class ShowOspfv3SummaryPrefixResult(TypedDict):
    """OSPFv3 data by process and address family."""

    processes: dict[OspfProcessId, ProcessEntry]


_PREFIX = re.compile(
    rf"([\da-fA-F:.]+/\d+)\s*Metric ({VALUE})"
    rf"(?:, External metric type ({VALUE}), Tag ({VALUE}))?"
)


def _parse_family(lines: list[str]) -> dict[str, dict[str, SummaryPrefix]]:
    prefixes: dict[str, SummaryPrefix] = {}
    for line in lines:
        if not (match := _PREFIX.fullmatch(line)):
            raise ValueError(f"Invalid summary prefix: {line}")
        entry = SummaryPrefix()
        if reported(match[2]):
            entry["metric"] = number_or_text(match[2])
        if reported(match[3]):
            entry["external_metric_type"] = number_or_text(match[3])
        if reported(match[4]):
            if not match[4].isdecimal():
                raise ValueError(f"Invalid summary prefix tag: {line}")
            entry["tag"] = int(match[4])
        insert(prefixes, match[1], entry, line)
    return {"prefixes": prefixes}


@register(OS.CISCO_IOSXE, "show ospfv3 summary-prefix")
class ShowOspfv3SummaryPrefixParser(
    BaseParser[ShowOspfv3SummaryPrefixResult, "ShowOspfv3SummaryPrefixResultWithNulls"]
):
    """Parse show ospfv3 summary-prefix."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfv3SummaryPrefixResult:
        """Read the reported ospfv3 summary-prefix data."""
        return ShowOspfv3SummaryPrefixResult(
            processes=parse_processes(output, _parse_family)
        )
