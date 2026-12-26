"""Parse IOS-XE CEF feature reports across VRFs."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._security import NUMBER, PLACEHOLDER, Lines
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_cef_vrf_feature_all import (
        ShowPlatformSoftwareCefVrfFeatureAllResultWithNulls,
    )


class Route(TypedDict):
    """Connected route and its routing descriptor block."""

    prefix: str
    known_via: str
    distance: NotRequired[int]
    metric: NotRequired[int]
    attributes: NotRequired[str]
    selected: NotRequired[bool]
    descriptor: NotRequired[str]
    interface: NotRequired[str]
    route_metric: NotRequired[int]
    traffic_share_count: NotRequired[int]


class VrfReport(TypedDict):
    """Lookup arguments, route result, and CEF diagnostics for one VRF."""

    address: str
    mask: str
    routing_table: NotRequired[str]
    route_message: NotRequired[str]
    route: NotRequired[Route]
    cef_message: NotRequired[str]
    switch: NotRequired[str]
    rp: NotRequired[str]
    fp: NotRequired[str]
    prefix: NotRequired[str]
    next_hop_message: NotRequired[str]


class ShowPlatformSoftwareCefVrfFeatureAllResult(TypedDict):
    """VRF selection and per-VRF reports."""

    vrf_selector: str
    vrfs: dict[VrfName, VrfReport]


def _route(lines: Lines, prefix: str) -> Route:
    source = lines.expect(
        rf'Known via "([^"]+)", distance {NUMBER}, metric {NUMBER} \((.+)\)'
    )
    route = Route(prefix=prefix, known_via=source[1])
    if source[2]:
        route["distance"] = int(source[2])
    if source[3]:
        route["metric"] = int(source[3])
    if not is_placeholder(source[4]):
        route["attributes"] = source[4]
    if lines.take("Routing Descriptor Blocks:"):
        path = lines.expect(rf"(\* )?(.+), via ({INTERFACE_NAME}|{PLACEHOLDER})")
        route["descriptor"] = path[2]
        if not is_placeholder(path[3]):
            route["interface"] = canonical_interface_name(path[3], os=OS.CISCO_IOSXE)
        if path[1]:
            route["selected"] = True
        if metric := lines.take(
            rf"Route metric is {NUMBER}, traffic share count is {NUMBER}"
        ):
            if metric[1]:
                route["route_metric"] = int(metric[1])
            if metric[2]:
                route["traffic_share_count"] = int(metric[2])
    return route


def _processors(report: VrfReport, lines: Lines) -> None:
    while row := lines.take(
        rf"-+ show platform software ip switch (\S+) (rp|fp) (\S+) cef "
        rf"prefix ({IPV4_PREFIX}) detail -+"
    ):
        if (
            row[2] in report
            or report.get("switch", row[1]) != row[1]
            or report.get("prefix", row[4]) != row[4]
        ):
            raise ValueError(f"Repeated or inconsistent processor lookup: {row[0]}")
        report["switch"] = row[1]
        report["prefix"] = row[4]
        if row[2] == "rp":
            report["rp"] = row[3]
        else:
            report["fp"] = row[3]


def _report(vrf: str, lines: Lines) -> VrfReport:
    lookup = lines.expect(
        rf"-+ show ip route vrf {re.escape(vrf)} ({IPV4_ADDRESS}) ({IPV4_ADDRESS}) -+"
    )
    report = VrfReport(address=lookup[1], mask=lookup[2])
    if table := lines.value(r"Routing Table: (\S+)"):
        report["routing_table"] = table
    if entry := lines.take(rf"Routing entry for ({IPV4_PREFIX})"):
        report["route"] = _route(lines, entry[1])
    elif message := lines.value(r"(% .+)"):
        report["route_message"] = message

    args = re.escape(f"{vrf} {lookup[1]} {lookup[2]}")
    if lines.take(rf"-+ show ip cef vrf {args} internal -+"):
        if cef := lines.value(r"(Invalid prefix/mask, .+)"):
            report["cef_message"] = cef
    _processors(report, lines)
    if summary := lines.value(r"=+ (.+?) =+"):
        report["next_hop_message"] = summary
    return report


@register(
    OS.CISCO_IOSXE,
    r"show platform software cef (?P<protocol>\S+) vrf (?P<vrf>\S+) "
    r"(?P<prefix>[^\s/]+/\d+) feature-all",
    doc_template="show platform software cef <protocol> vrf <vrf> <prefix> feature-all",
)
class ShowPlatformSoftwareCefVrfFeatureAllParser(
    BaseParser[
        ShowPlatformSoftwareCefVrfFeatureAllResult,
        "ShowPlatformSoftwareCefVrfFeatureAllResultWithNulls",
    ]
):
    """Read CEF feature reports across VRFs."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareCefVrfFeatureAllResult:
        """Parse CEF feature reports across VRFs."""
        lines = Lines(
            output, r"show platform software cef \S+ vrf \S+ \S+/\d+ feature-all"
        )
        selector = lines.expect(r"For ALL VRFs (\S+)")
        reports: dict[str, VrfReport] = {}
        while lines.rows:
            vrf = lines.expect(r"VRF (\S+)")
            add(reports, vrf[1], _report(vrf[1], lines), vrf[0])
        if not reports:
            raise ValueError("Missing CEF VRF reports")
        return ShowPlatformSoftwareCefVrfFeatureAllResult(
            vrf_selector=selector[1], vrfs=reports
        )
