"""Parse IOS-XE 'show mpls traffic-eng link-management advertisements' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add
from ._mpls import NUMBER, MplsLines, has_value, srlgs
from .show_mpls_traffic_eng_topology import LinkId, Priority

if TYPE_CHECKING:
    from ...nulls.iosxe.show_mpls_traffic_eng_link_management_advertisements import (
        ShowMplsTrafficEngLinkManagementAdvertisementsResultWithNulls,
    )


class Bandwidth(TypedDict, total=False):
    """Reservable downstream bandwidth at one priority."""

    global_pool_kbps: int
    sub_pool_kbps: int


class Link(TypedDict):
    """Advertised link properties and optional downstream reservations."""

    interface: str
    subnet_type: str
    address: str
    designated_router: NotRequired[str]
    te_metric: NotRequired[int]
    igp_metric: NotRequired[int]
    srlgs: NotRequired[list[str]]
    physical_bandwidth_kbps: NotRequired[int]
    res_global_bw_kbps: NotRequired[int]
    res_sub_bw_kbps: NotRequired[int]
    downstream: NotRequired[dict[Priority, Bandwidth]]
    attribute_flags: str


class ShowMplsTrafficEngLinkManagementAdvertisementsResult(TypedDict):
    """Traffic engineering advertisements by link ID."""

    links: dict[LinkId, Link]


def _downstream(lines: MplsLines) -> dict[str, Bandwidth]:
    columns = lines.take(r"Global Pool\s+Sub Pool")
    lines.take(r"-+\s+-+")
    table: dict[str, Bandwidth] = {}
    while row := lines.accept(
        rf"Reservable Bandwidth\[(\d+)\]:\s+{NUMBER}(?:\s+{NUMBER})?\s+kbits/sec"
    ):
        entry = Bandwidth()
        global_bw, sub_bw = row[2], row[3]
        if row[3] is None and row.end(2) - row.end(1) > len(columns[0]):
            global_bw, sub_bw = None, global_bw
        if global_bw:
            entry["global_pool_kbps"] = int(global_bw)
        if sub_bw:
            entry["sub_pool_kbps"] = int(sub_bw)
        add(table, row[1], entry, row[0])
    if not table:
        raise ValueError(f"Missing reservable bandwidth before: {lines.line}")
    return table


def _link(lines: MplsLines, name: str) -> Link:
    entry: dict = {
        "interface": canonical_interface_name(name, os=OS.CISCO_IOSXE),
        "subnet_type": lines.take(r"Link Subnet Type:\s+(.+)")[1],
        "address": lines.take(r"Link IP Address:\s+(\S+)")[1],
    }
    if (dr := lines.accept(r"Designated Router:\s+(.+)")) and has_value(dr[1]):
        entry["designated_router"] = dr[1]
    for label, key in (("TE", "te_metric"), ("IGP", "igp_metric")):
        if (row := lines.accept(rf"{label} metric:\s+{NUMBER}")) and row[1]:
            entry[key] = int(row[1])
    if (groups := srlgs(lines)) is not None:
        entry["srlgs"] = groups
    for label, key in (
        ("Physical Bandwidth", "physical_bandwidth_kbps"),
        (r"Res\. Global BW", "res_global_bw_kbps"),
        (r"Res\. Sub BW", "res_sub_bw_kbps"),
    ):
        if (row := lines.accept(rf"{label}:\s+{NUMBER} kbits/sec")) and row[1]:
            entry[key] = int(row[1])
    if lines.accept("Downstream::"):
        entry["downstream"] = _downstream(lines)
    entry["attribute_flags"] = lines.take(r"Attribute Flags:\s+(\S+)")[1]
    return cast(Link, entry)


@register(OS.CISCO_IOSXE, "show mpls traffic-eng link-management advertisements")
class ShowMplsTrafficEngLinkManagementAdvertisementsParser(
    BaseParser[
        ShowMplsTrafficEngLinkManagementAdvertisementsResult,
        "ShowMplsTrafficEngLinkManagementAdvertisementsResultWithNulls",
    ]
):
    """Read advertised link metrics and bandwidth pools."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsTrafficEngLinkManagementAdvertisementsResult:
        """Read advertised link metrics and bandwidth pools."""
        lines = MplsLines(output)
        links: dict[str, Link] = {}
        while row := lines.accept(rf"Link ID::\s+(\d+) \(({INTERFACE_NAME})\)"):
            add(links, row[1], _link(lines, row[2]), row[0])
        lines.finish()
        if not links:
            raise ValueError("No link advertisements")
        return {"links": links}
