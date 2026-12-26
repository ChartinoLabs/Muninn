"""Parse IOS-XE LISP L2 multihoming site information."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, is_placeholder, read_fields
from muninn.parsers.iosxe._routing import interface
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._lisp_reports import lines
from ._lisp_tables import SiteId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_multihoming_site_id import (
        ShowLispMultihomingSiteIdResultWithNulls,
    )

TopId = Annotated[str, SchemaDoc("LISP top ID.")]


class Site(TypedDict, total=False):
    """Operating mode and attached interfaces."""

    type: str
    mode: str
    peer_sync: str
    stp_tracking: str
    interface_type: str
    interfaces: list[str]


class ShowLispMultihomingSiteIdResult(TypedDict):
    """Multihoming sites by LISP top ID and site ID."""

    top_ids: dict[TopId, dict[SiteId, Site]]


_LABELS = {
    "Type": "type",
    "Mode": "mode",
    "Peer Sync": "peer_sync",
    "STP Tracking": "stp_tracking",
    "Interface(s)": "interfaces",
}


def _site(rows: list[str]) -> Site:
    values = read_fields(rows, _LABELS, set(), strict=True)
    interfaces = values.pop("interfaces", None)
    site = cast(Site, values)
    if isinstance(interfaces, str):
        kind, *names = interfaces.split()
        site["interface_type"] = kind
        if not is_placeholder(" ".join(names)):
            site["interfaces"] = [interface(name) for name in names]
    return site


@register(OS.CISCO_IOSXE, "show lisp multihoming site-id *")
@register(
    OS.CISCO_IOSXE,
    r"show lisp multihoming site-id (?P<site_id>\d+)",
    doc_template="show lisp multihoming site-id <site-id>",
)
class ShowLispMultihomingSiteIdParser(
    BaseParser[
        ShowLispMultihomingSiteIdResult, "ShowLispMultihomingSiteIdResultWithNulls"
    ]
):
    """Parse LISP L2 multihoming site information."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispMultihomingSiteIdResult:
        """Expand the abbreviated interface name following its type."""
        result = ShowLispMultihomingSiteIdResult(top_ids={})
        title = r"LISP L2 Multihoming Information for LISP top ID (\d+)"
        for top, rows in blocks(lines(output), title):
            sites: dict[str, Site] = {}
            for site, body in blocks(rows, r"Multihoming Site ID:\s+(\d+)"):
                add(sites, site[1], _site(body), site[0])
            if not sites:
                raise ValueError(f"Missing sites after {top[0]}")
            add(result["top_ids"], top[1], sites, top[0])
        return result
