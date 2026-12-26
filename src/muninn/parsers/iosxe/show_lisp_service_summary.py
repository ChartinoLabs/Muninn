"""Parse IOS-XE show lisp service <service> summary output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    is_placeholder,
    read_fields,
    sparse_row,
)
from muninn.registry import register
from muninn.schema import InterfaceName, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._lisp_reports import NAME, SERVICE, router_id, sections, table_lines, values
from ._lisp_tables import RouterId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_service_summary import (
        ShowLispServiceSummaryResultWithNulls,
    )


class Interface(TypedDict, total=False):
    """Database and map-cache information for an EID interface."""

    db_size: int
    rloc_check_pending: bool
    rloc_consistency_problem: bool
    db_no_route: int
    cache_size: int
    incomplete_percent: float
    cache_idle_percent: float
    role: str


class Summary(TypedDict, total=False):
    """Interface rows and totals printed for a router."""

    instance_count: int
    vrfs: dict[VrfName, dict[InterfaceName, Interface]]
    interfaces: dict[InterfaceName, Interface]
    eid_tables: int
    database_entries: int
    inactive_database_entries: int
    maximum_database_entries: int
    eid_tables_with_inconsistent_locators: int
    map_cache_entries: int
    maximum_map_cache_entries: int
    eid_tables_with_incomplete_map_cache_entries: int
    eid_tables_pending_map_cache_update_to_fib: int


class ShowLispServiceSummaryResult(TypedDict):
    """Service summaries keyed by LISP router."""

    routers: dict[RouterId, Summary]


_HEADINGS = {
    "Key: DB - Local EID Database entry count (@ - RLOC check pending",
    "* - RLOC consistency problem),",
    "DB no route - Local EID DB entries with no matching RIB route,",
    "Cache - Remote EID mapping cache size, IID - Instance ID,",
    "Role - Configured Role",
    "Interface DB DB no Cache Incom Cache",
    "EID VRF name (.IID) size route size plete Idle Role",
}
_TOTALS = {
    "Instance count": "instance_count",
    "Number of eid-tables": "eid_tables",
    "Maximum database entries": "maximum_database_entries",
    "EID-tables with inconsistent locators": "eid_tables_with_inconsistent_locators",
    "Total number of map-cache entries": "map_cache_entries",
    "Maximum map-cache entries": "maximum_map_cache_entries",
    "EID-tables with incomplete map-cache entries": (
        "eid_tables_with_incomplete_map_cache_entries"
    ),
    "EID-tables pending map-cache update to FIB": (
        "eid_tables_pending_map_cache_update_to_fib"
    ),
}
_DATABASE = re.compile(
    rf"Total number of database entries:\s+(?P<database_entries>{NUMBER}) "
    rf"\(inactive (?P<inactive_database_entries>{NUMBER})\)"
)
_PERCENT = rf"(?:\d+(?:\.\d+)?%|{PLACEHOLDER})"
_ROW = re.compile(
    r"(?:(\S+?)(?:\s+|(?=LISP\d+\.)))?(\S+\.\d+)\s+"
    rf"(?P<db_size>{NUMBER})([@*]?)\s+(?P<db_no_route>{NUMBER})"
    rf"\s+(?P<cache_size>{NUMBER})\s+({_PERCENT})\s+({_PERCENT})(?:\s+"
    rf"(?P<role>{CELL}))?"
)


def _interface(summary: Summary, line: str) -> None:
    match = _ROW.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid LISP interface summary: {line}")
    entry = cast(
        Interface, values(match, numbers=("db_size", "db_no_route", "cache_size"))
    )
    if match[4] == "@":
        entry["rloc_check_pending"] = True
    elif match[4] == "*":
        entry["rloc_consistency_problem"] = True
    if not is_placeholder(match[7]):
        entry["incomplete_percent"] = float(match[7][:-1])
    if not is_placeholder(match[8]):
        entry["cache_idle_percent"] = float(match[8][:-1])
    name = canonical_interface_name(match[2], os=OS.CISCO_IOSXE)
    if match[1] and not is_placeholder(match[1]):
        interfaces = summary.setdefault("vrfs", {}).setdefault(match[1], {})
    else:
        interfaces = summary.setdefault("interfaces", {})
    add(interfaces, name, entry, line)


def _summary(rows: list[str]) -> Summary:
    fields: dict[str, object] = {}
    summary = cast(Summary, fields)
    for raw in table_lines(rows, 20):
        line = raw.strip()
        if " ".join(line.split()) in _HEADINGS:
            continue
        if match := _DATABASE.fullmatch(line):
            counters = values(
                match, numbers=("database_entries", "inactive_database_entries")
            )
        elif line.partition(":")[0] in _TOTALS:
            counters = read_fields([line], _TOTALS, set(_TOTALS.values()), strict=True)
        else:
            # Right-aligned counters end at the same offsets with or without a VRF.
            gaps = (31, 37, 44, 51, 57, 63)
            if not raw[:20].isspace():
                gaps = (19, *gaps)
            _interface(summary, sparse_row(raw, gaps).strip())
            continue
        for key, value in counters.items():
            add(fields, key, value, line)
    if not fields:
        raise ValueError("Missing LISP service summary")
    return summary


@register(
    OS.CISCO_IOSXE,
    rf"show lisp service {SERVICE} summary",
    doc_template="show lisp service <service> summary",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp (?P<lisp_id>\d+|all) service {SERVICE} summary",
    doc_template="show lisp <lisp-id> service <service> summary",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp locator-table (?P<locator_table>{NAME}) service "
    rf"{SERVICE} summary",
    doc_template="show lisp locator-table <locator-table> service <service> summary",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp locator-table vrf (?P<vrf>{NAME}) service "
    rf"{SERVICE} summary",
    doc_template="show lisp locator-table vrf <vrf> service <service> summary",
)
class ShowLispServiceSummaryParser(
    BaseParser[ShowLispServiceSummaryResult, "ShowLispServiceSummaryResultWithNulls"]
):
    """Parse show lisp service <service> summary output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispServiceSummaryResult:
        """Keep unnamed interfaces separate from named EID VRFs."""
        routers: dict[str, Summary] = {}
        for banner, _, rows in sections(output, r"Router-lisp ID:\s+\d+"):
            if not rows:
                raise ValueError("Missing LISP service summary")
            router = router_id(banner, rows[0].strip())
            add(routers, router, _summary(rows[1:]), rows[0])
        return {"routers": routers}
