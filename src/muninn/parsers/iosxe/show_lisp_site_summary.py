"""Parse IOS-XE show lisp site summary output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    counter_value,
    named_blocks,
    read_fields,
    sparse_row,
)
from muninn.registry import register
from muninn.schema import AddressFamily
from muninn.tags import ParserTag

from ._lisp_reports import NAME, sections, table_lines
from ._lisp_statistics import counts
from ._lisp_tables import RouterId, SiteName

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_site_summary import (
        ShowLispSiteSummaryResultWithNulls,
    )


class SiteCounters(TypedDict, total=False):
    """Registration counts by site and address family."""

    configured: int
    registered: int
    inconsistent: int


class EidCounters(TypedDict, total=False):
    """EID prefix totals for one address family."""

    configured_eid_prefixes: int
    registered_eid_prefixes: int


class Summary(TypedDict):
    """Site registration limits, site counts, and EID counts."""

    sites: dict[SiteName, dict[AddressFamily, SiteCounters]]
    site_registration_limit: NotRequired[int]
    site_registration_count: NotRequired[int]
    address_resolution_entries: NotRequired[int]
    configured_sites: NotRequired[int]
    registered_sites: NotRequired[int]
    sites_with_inconsistent_registrations: NotRequired[int]
    address_families: NotRequired[dict[AddressFamily, EidCounters]]


class ShowLispSiteSummaryResult(TypedDict):
    """Site summaries by LISP router ID."""

    routers: dict[RouterId, Summary]


_TOTALS = {
    "Number of address-resolution entries": "address_resolution_entries",
    "Number of configured sites": "configured_sites",
    "Number of registered sites": "registered_sites",
    "Sites with inconsistent registrations": "sites_with_inconsistent_registrations",
}
_PREFIXES = {
    "Number of configured EID prefixes": "configured_eid_prefixes",
    "Number of registered EID prefixes": "registered_eid_prefixes",
}
_ROUTER = re.compile(r"Site-registration (limit|count) for router lisp (\d+):\s+(.+)")


def _site(line: str, families: list[str]) -> dict[str, SiteCounters]:
    cells = re.findall(CELL, line)[1:]
    if len(cells) != 3 * len(families):
        raise ValueError(f"Invalid site summary: {line}")
    entries: dict[str, SiteCounters] = {}
    for index, family in enumerate(families):
        group = cells[index * 3 : index * 3 + 3]
        fields = counts(line, group, "configured", "registered", "inconsistent")
        add(entries, family, cast(SiteCounters, fields), line)
    return entries


def _summary(router: str | None, rows: list[str]) -> tuple[str, Summary]:
    sites: dict[str, dict[str, SiteCounters]] = {}
    fields: dict[str, object] = {"sites": sites}
    if len(rows) < 3:
        raise ValueError("Missing site summary")
    families = re.findall(r"-+\s+(\S+)\s+-+", rows[0])
    if not families or rows[1].split() != ["Site", "name"] + [
        "Configured",
        "Registered",
        "Incons",
    ] * len(families):
        raise ValueError(f"Invalid site headings: {rows[:2]}")
    gaps = tuple(
        m.start() - 1 for m in re.finditer("Configured|Registered|Incons", rows[1])
    )
    lines = table_lines(rows[2:], gaps[0] + 1)
    for line in lines:
        if match := _ROUTER.fullmatch(line):
            router = router or match[2]
        elif line.partition(":")[0] not in _TOTALS and line not in families:
            add(sites, line.split()[0], _site(sparse_row(line, gaps), families), line)
            continue
        if router is not None:
            _totals(fields, router, families, [line, *lines])
            break
        raise ValueError(f"Missing LISP router: {line}")
    if router is None or not sites:
        raise ValueError("Missing LISP router or site rows")
    return router, cast(Summary, fields)


def _totals(
    fields: dict[str, object], router: str, families: list[str], rows: list[str]
) -> None:
    for index, line in enumerate(rows):
        if line in families:
            totals = named_blocks(
                rows[index:], re.compile("(" + "|".join(map(re.escape, families)) + ")")
            )
            fields["address_families"] = {
                key: read_fields(body, _PREFIXES, set(_PREFIXES.values()), strict=True)
                for key, body in totals.items()
            }
            break
        if match := _ROUTER.fullmatch(line):
            if match[2] != router:
                raise ValueError(f"Inconsistent LISP router: {line}")
            if (value := counter_value(match[3], line)) is not None:
                add(fields, "site_registration_" + match[1], value, line)
        else:
            for key, number in read_fields(
                [line], _TOTALS, set(_TOTALS.values()), strict=True
            ).items():
                add(fields, key, number, line)


@register(OS.CISCO_IOSXE, "show lisp site summary")
@register(
    OS.CISCO_IOSXE,
    r"show lisp (?P<lisp_id>\d+|all) site summary",
    doc_template="show lisp <lisp-id> site summary",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp site summary instance-id (?P<instance_id>\d+|\*)",
    doc_template="show lisp site summary instance-id <instance-id>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp site summary eid-table vrf (?P<vrf>{NAME})",
    doc_template="show lisp site summary eid-table vrf <vrf>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp site summary eid-table (?P<eid_table>vlan \d+|{NAME})",
    doc_template="show lisp site summary eid-table <eid-table>",
)
class ShowLispSiteSummaryParser(
    BaseParser[ShowLispSiteSummaryResult, "ShowLispSiteSummaryResultWithNulls"]
):
    """Parse show lisp site summary output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispSiteSummaryResult:
        """Read family columns separately from the reported prefix totals."""
        routers: dict[str, Summary] = {}
        for banner, _, rows in sections(output, r"-+\s+.+\s+-+"):
            router, summary = _summary(banner, [row.strip() for row in rows])
            add(routers, router, summary, f"Site-registration for router lisp {router}")
        return {"routers": routers}
