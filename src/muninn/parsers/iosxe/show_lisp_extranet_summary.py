"""Parse IOS-XE LISP extranet summary output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

from ._fields import add
from ._lisp_tables import InstanceId, lisp_lines
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_extranet_summary import (
        ShowLispExtranetSummaryResultWithNulls,
    )


ExtranetName = Annotated[str, SchemaDoc("Extranet name.")]


class PrefixCounts(TypedDict):
    """EID prefix counts by family and in total."""

    address_families: dict[AddressFamily, int]
    total: NotRequired[int]


class Extranet(TypedDict):
    """Provider, subscriber, and combined counts."""

    provider_instances: dict[InstanceId, PrefixCounts]
    total_subscriber_instances: NotRequired[int]
    subscriber_eid_prefixes: PrefixCounts
    eid_prefixes: PrefixCounts


class Limits(TypedDict):
    """Global prefix limit and current total."""

    max_allowed: NotRequired[int]
    total: NotRequired[int]


class ShowLispExtranetSummaryResult(TypedDict):
    """Global and per-extranet counts."""

    total_extranets: NotRequired[int]
    eid_prefixes: dict[AddressFamily, Limits]
    extranets: dict[ExtranetName, Extranet]


def _counts(lines: Lines, role: str) -> PrefixCounts:
    result: PrefixCounts = {"address_families": {}}
    seen: set[str] = set()
    while row := lines.take(rf"Total {role}(\S+) EID prefixes\s*:\s*{NUMBER}"):
        if row[1] in seen:
            raise ValueError(f"Duplicate count: {row[0]}")
        seen.add(row[1])
        if row[2]:
            result["address_families"][row[1]] = int(row[2])
    if total := lines.expect(rf"Total {role}EID prefixes\s*:\s*{NUMBER}")[1]:
        result["total"] = int(total)
    return result


def _extranet(lines: Lines) -> Extranet:
    providers: dict[str, PrefixCounts] = {}
    while provider := lines.take(r"Provider Instance ID\s*:\s*(\d+)"):
        add(providers, provider[1], _counts(lines, "Provider "), provider[0])
    subscribers = lines.expect(rf"Total Subscriber Instances\s*:\s*{NUMBER}")[1]
    entry: Extranet = {
        "provider_instances": providers,
        "subscriber_eid_prefixes": _counts(lines, "Subscriber "),
        "eid_prefixes": _counts(lines, ""),
    }
    if subscribers:
        entry["total_subscriber_instances"] = int(subscribers)
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show lisp (?P<lisp_id>\d+) extranet summary",
    doc_template="show lisp <lisp-id> extranet summary",
)
@register(OS.CISCO_IOSXE, "show lisp extranet summary")
class ShowLispExtranetSummaryParser(
    BaseParser[ShowLispExtranetSummaryResult, "ShowLispExtranetSummaryResultWithNulls"]
):
    """Parse LISP extranet summary reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispExtranetSummaryResult:
        """Read the reported LISP extranet summary."""
        lines = lisp_lines(output)
        lines.expect("Extranet summary")
        lines.expect("-+")
        result: ShowLispExtranetSummaryResult = {
            "eid_prefixes": {},
            "extranets": {},
        }
        if count := lines.expect(rf"Total extranets: {NUMBER}")[1]:
            result["total_extranets"] = int(count)
        while limit := lines.take(
            rf"Max allowed Extranet (\S+) EID prefixes\s*:\s*{NUMBER}"
        ):
            total = lines.expect(
                rf"Total Extranet {re.escape(limit[1])} EID prefixes\s*:\s*{NUMBER}"
            )
            counts: Limits = {}
            if limit[2]:
                counts["max_allowed"] = int(limit[2])
            if total[1]:
                counts["total"] = int(total[1])
            add(result["eid_prefixes"], limit[1], counts, limit[0])
        while lines.rows:
            name = lines.expect(r"Extranet name: (.+)")
            add(result["extranets"], name[1], _extranet(lines), name[0])
        return result
