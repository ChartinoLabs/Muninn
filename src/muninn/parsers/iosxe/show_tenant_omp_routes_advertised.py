"""Parse advertised OMP prefixes for an IOS-XE tenant."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag

from ._sdwan import read_heading, read_row, read_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_tenant_omp_routes_advertised import (
        ShowTenantOmpRoutesAdvertisedResultWithNulls,
    )


VpnId = Annotated[str, SchemaDoc("VPN ID.")]


class ShowTenantOmpRoutesAdvertisedResult(TypedDict):
    """Advertised OMP prefixes in CLI order for each VPN."""

    vpns: dict[VpnId, list[Prefix]]


@register(
    OS.CISCO_IOSXE,
    r"show tenant (?P<tenant>[^|\s]+) omp routes vpn (?P<vpn>\d+) advertised",
    doc_template="show tenant <tenant> omp routes vpn <vpn> advertised",
)
@register(
    OS.CISCO_IOSXE,
    r"show tenant (?P<tenant>[^|\s]+) omp routes advertised",
    doc_template="show tenant <tenant> omp routes advertised",
)
class ShowTenantOmpRoutesAdvertisedParser(
    BaseParser[
        ShowTenantOmpRoutesAdvertisedResult,
        "ShowTenantOmpRoutesAdvertisedResultWithNulls",
    ]
):
    """Read advertised OMP routes for one or all tenant VPNs."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SDWAN, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowTenantOmpRoutesAdvertisedResult:
        """Group advertised prefixes by the VPN ID printed on each row."""
        rows = read_rows(output, r"tenant \S+ omp routes(?: vpn \d+)? advertised")
        read_heading(rows, "VPN PREFIX")
        vpns: dict[str, list[str]] = {}
        seen: set[tuple[str, str]] = set()
        while rows:
            row = read_row(rows, rf"(\d+)\s+({IPV4_PREFIX})")
            vpn, prefix = row.groups()
            if (vpn, prefix) in seen:
                raise ValueError(f"Duplicate advertised OMP route: {row[0]}")
            seen.add((vpn, prefix))
            vpns.setdefault(vpn, []).append(prefix)
        return ShowTenantOmpRoutesAdvertisedResult(vpns=vpns)
