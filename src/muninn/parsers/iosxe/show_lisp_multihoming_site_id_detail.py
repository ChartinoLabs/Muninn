"""Parse IOS-XE show lisp multihoming site-id detail output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

from ._lisp_multihoming import (
    SITE,
    SITE_LABELS,
    TOP,
    Peer,
    SiteSettings,
    TopId,
    fields,
    normalize_interface,
    peers,
)
from ._lisp_reports import present
from ._lisp_tables import Locator, SiteId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_multihoming_site_id_detail import (
        ShowLispMultihomingSiteIdDetailResultWithNulls,
    )


class DfStatus(TypedDict, total=False):
    """Instance IDs or the printed All designation."""

    active: list[str]
    standby: list[str]


class Site(SiteSettings, total=False):
    """Settings, locators, and designated forwarder assignments."""

    type: str
    peers: dict[Locator, Peer]
    df_status: DfStatus


class ShowLispMultihomingSiteIdDetailResult(TypedDict):
    """Multihoming sites by LISP top ID and site ID."""

    lisp_instances: dict[TopId, dict[SiteId, Site]]


def _assignments(lines: Lines, label: str) -> list[str]:
    value = lines.value(rf"{label}:\s+(.+)")
    if not value:
        return []
    while value.endswith(","):
        value += lines.expect(rf"{NUMBER}(?:,\s*{NUMBER})*,?")[0]
    return [item for item in re.split(r"\s*,\s*", value) if present(item)]


def _site(lines: Lines) -> Site:
    site = Site()
    fields(lines, site, {**SITE_LABELS, "Type": "type"}, ("l2_host_count",))
    normalize_interface(site)
    if lines.take("Multihoming Peers:"):
        site["peers"] = peers(lines)
    if lines.take("DF Status:"):
        status = DfStatus()
        if active := _assignments(lines, "Active"):
            status["active"] = active
        if standby := _assignments(lines, "Standby"):
            status["standby"] = standby
        if status:
            site["df_status"] = status
    if not site:
        raise ValueError(f"Missing site information: {lines.next_line}")
    return site


@register(OS.CISCO_IOSXE, "show lisp multihoming site-id * detail")
@register(
    OS.CISCO_IOSXE,
    r"show lisp multihoming site-id (?P<site_id>\d+) detail",
    doc_template="show lisp multihoming site-id <site-id> detail",
)
class ShowLispMultihomingSiteIdDetailParser(
    BaseParser[
        ShowLispMultihomingSiteIdDetailResult,
        "ShowLispMultihomingSiteIdDetailResultWithNulls",
    ]
):
    """Parse show lisp multihoming site-id detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispMultihomingSiteIdDetailResult:
        """Read each site in the LISP report."""
        lines = Lines(output, r"show lisp multihoming site-id (?:\d+|\*) detail")
        result = ShowLispMultihomingSiteIdDetailResult(lisp_instances={})
        while lines.next_line:
            top = lines.expect(TOP)
            sites: dict[str, Site] = {}
            while row := lines.take(SITE):
                add(sites, row[1], _site(lines), row[0])
            if not sites:
                raise ValueError(f"Missing multihoming sites: {lines.next_line}")
            add(result["lisp_instances"], top[1], sites, top[0])
        return result
