"""Parse IOS-XE LISP server summary output."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily
from muninn.tags import ParserTag

from ._fields import add, blocks, sparse_row
from ._lisp_reports import (
    AF,
    SCOPED_DOC,
    SERVICE,
    SINGLE_INSTANCE,
    lines as report_lines,
)
from ._lisp_tables import InstanceId, RouterId, SiteName, no_locator_table, reports
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_server_summary import (
        ShowLispServerSummaryResultWithNulls,
    )


class Site(TypedDict):
    """Registration counts for one site."""

    configured: NotRequired[int]
    registered: NotRequired[int]
    inconsistent: NotRequired[int]


class Summary(TypedDict):
    """Site and EID counts for one address family."""

    locator_table_configured: NotRequired[bool]
    sites: dict[SiteName, Site]
    site_registration_limit: NotRequired[int]
    site_registration_count: NotRequired[int]
    configured_sites: NotRequired[int]
    registered_sites: NotRequired[int]
    sites_with_inconsistent_registrations: NotRequired[int]
    configured_eid_prefixes: NotRequired[int]
    registered_eid_prefixes: NotRequired[int]
    instance_service_limit: NotRequired[int]
    registration_history_size: NotRequired[int]
    registration_history_limit: NotRequired[int]


class Router(TypedDict):
    """Summary grouped by instance when the banner specifies one."""

    instances: NotRequired[dict[InstanceId, dict[AddressFamily, Summary]]]
    address_families: NotRequired[dict[AddressFamily, Summary]]


class ShowLispServerSummaryResult(TypedDict):
    """LISP site summaries by router."""

    routers: dict[RouterId, Router]


def _sites(lines: Lines) -> dict[str, Site]:
    header = lines.expect(r"Site name\s+Configured\s+Registered\s+Incons")[0]
    gaps = tuple(
        header.index(label) - 1 for label in ("Configured", "Registered", "Incons")
    )
    sites: dict[str, Site] = {}
    pattern = rf"(\S+)\s+{NUMBER}\s+{NUMBER}\s+{NUMBER}"
    while lines.rows:
        line = lines.next_line
        if len(line) >= gaps[0] and " " not in line and len(lines.rows) > 1:
            line += " " + lines.rows[1]
        row = re.fullmatch(pattern, line) or re.fullmatch(
            pattern, sparse_row(line, gaps)
        )
        if not row:
            break
        wrapped = line != lines.next_line
        lines.rows.popleft()
        if wrapped:
            lines.rows.popleft()
        site: Site = {}
        if row[2]:
            site["configured"] = int(row[2])
        if row[3]:
            site["registered"] = int(row[3])
        if row[4]:
            site["inconsistent"] = int(row[4])
        add(sites, row[1], site, row[0])
    return sites


def _summary(lines: Lines, router: str, family: str) -> Summary:
    sites = _sites(lines)
    limit = lines.number(rf"Site-registration limit for router lisp {router}:\s+(.+)")
    count = lines.number(rf"Site-registration count for router lisp {router}:\s+(.+)")
    summary: Summary = {"sites": sites}
    if (configured := lines.number(r"Number of configured sites:\s+(.+)")) is not None:
        summary["configured_sites"] = configured
    if (registered := lines.number(r"Number of registered sites:\s+(.+)")) is not None:
        summary["registered_sites"] = registered
    inconsistent = lines.number(r"Sites with inconsistent registrations:\s+(.+)")
    if inconsistent is not None:
        summary["sites_with_inconsistent_registrations"] = inconsistent
    if limit is not None:
        summary["site_registration_limit"] = limit
    if count is not None:
        summary["site_registration_count"] = count
    if lines.take(re.escape(family)):
        configured = lines.number(r"Number of configured EID prefixes:\s+(.+)")
        registered = lines.number(r"Number of registered EID prefixes:\s+(.+)")
        if configured is not None:
            summary["configured_eid_prefixes"] = configured
        if registered is not None:
            summary["registered_eid_prefixes"] = registered
    _limits(lines, summary)
    return summary


def _limits(lines: Lines, summary: Summary) -> None:
    service_limit = lines.number(r"Instance-Service site-registration limit:\s+(.+)")
    if service_limit is not None:
        summary["instance_service_limit"] = service_limit
    if history := lines.take(rf"Registration-history size/limit:\s+{NUMBER}/{NUMBER}"):
        if history[1]:
            summary["registration_history_size"] = int(history[1])
        if history[2]:
            summary["registration_history_limit"] = int(history[2])


def _reports(output: str) -> Iterator[tuple[str, str | None, Lines]]:
    if "Output for router lisp " in output:
        yield from reports(output)
        return
    for title, body in blocks(report_lines(output), r"-+\s+(\S+)\s+-+"):
        for line in body:
            if match := re.fullmatch(
                r"Site-registration (?:count|limit) for router lisp (\d+):\s+.+", line
            ):
                break
        else:
            raise ValueError(f"Missing router ID after {title[0]}: {body}")
        lines = Lines.from_rows([title[0], *body])
        yield match[1], None, lines
        lines.finish()


@register(
    OS.CISCO_IOSXE,
    rf"{SINGLE_INSTANCE} {AF} server summary",
    doc_template=f"{SCOPED_DOC} <address-family> server summary",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp all instance-id (?P<instance_id>\d+|\*) "
    rf"{SERVICE} server summary",
    doc_template="show lisp all instance-id <instance-id> <service> server summary",
)
class ShowLispServerSummaryParser(
    BaseParser[ShowLispServerSummaryResult, "ShowLispServerSummaryResultWithNulls"]
):
    """Parse LISP server summary reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispServerSummaryResult:
        """Read the reported LISP server summary."""
        result: ShowLispServerSummaryResult = {"routers": {}}
        for router, iid, lines in _reports(output):
            missing = no_locator_table(lines)
            heading = lines.expect(r"-+\s+(\S+)\s+-+")
            summary = _summary(lines, router, heading[1])
            if missing:
                summary["locator_table_configured"] = False
            entry = result["routers"].setdefault(router, {})
            if iid:
                families = entry.setdefault("instances", {}).setdefault(iid, {})
            else:
                families = entry.setdefault("address_families", {})
            add(families, heading[1], summary, heading[0])
        return result
