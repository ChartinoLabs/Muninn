"""Parse IOS-XE FED Insight multicast routes by switch or VRF."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import (
    IDENTIFIER,
    SWITCH,
    SWITCH_DOC,
    IpVersion,
    SwitchGid,
    VrfGid,
    counter_data,
    insight_lines,
    table,
)
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import IP_ADDRESS, PLACEHOLDER
from muninn.registry import register
from muninn.schema import GroupAddress, SourceAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_multicast_routes import (  # noqa: E501
        ShowFedInsightMulticastRoutesResultWithNulls,
    )


class Route(TypedDict):
    """Multicast destination and reverse path information."""

    switch_cookie: NotRequired[str]
    vrf_cookie: NotRequired[str]
    l2_mcg_gid: NotRequired[str]
    l2_mcg_cookie: NotRequired[str]
    l3_mcg_gid: NotRequired[str]
    l3_mcg_cookie: NotRequired[str]
    snoop: NotRequired[bool | str]
    rpf_enabled: NotRequired[bool | str]
    rpf_path_type: NotRequired[str]
    rpf_path_id: NotRequired[str]
    rpf_fail_punt: NotRequired[bool | str]
    counter_id: NotRequired[str]
    counter_data: NotRequired[list[int]]


Routes = dict[IpVersion, dict[GroupAddress, dict[SourceAddress, Route]]]


class ShowFedInsightMulticastRoutesResult(TypedDict):
    """Multicast routes by switch or VRF."""

    switches: NotRequired[dict[SwitchGid, Routes]]
    vrfs: NotRequired[dict[VrfGid, Routes]]
    dev_ids: NotRequired[list[str]]


_HEADERS = (
    ("switch_gid switch_cookie ip_version saddr gaddr l2_mcg_gid l2_mcg_cookie"),
    ("switch_gid switch_cookie ip_version saddr gaddr l3_mcg_gid l3_mcg_cookie"),
    (
        "vrf_gid vrf_cookie ip_version saddr gaddr l3_mcg_gid l3_mcg_cookie snoop "
        "rpf_enabled rpf_path_type rpf_path_id rpf_fail_punt counter_id "
        "counter_data"
    ),
)


@register(
    OS.CISCO_IOSXE, SWITCH + r"l2m_routes", doc_template=SWITCH_DOC + "l2m_routes"
)
@register(
    OS.CISCO_IOSXE, SWITCH + r"l3m_routes", doc_template=SWITCH_DOC + "l3m_routes"
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"l2m_routes\((?P<switch_gid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "l2m_routes(<switch-gid>)",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"l3m_routes\((?P<filter>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "l3m_routes(<filter>)",
)
class ShowFedInsightMulticastRoutesParser(
    BaseParser[
        ShowFedInsightMulticastRoutesResult,
        "ShowFedInsightMulticastRoutesResultWithNulls",
    ]
):
    """Parse FED Insight multicast routes by switch or VRF."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.MULTICAST}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightMulticastRoutesResult:
        """Read the reported multicast routes by switch or VRF."""
        lines = insight_lines(output)
        result = ShowFedInsightMulticastRoutesResult()
        for row in table(lines, *_HEADERS):
            if "vrf_gid" in row.fields:
                routes = result.setdefault("vrfs", {}).setdefault(
                    row.key("vrf_gid"), {}
                )
            else:
                routes = result.setdefault("switches", {}).setdefault(
                    row.key("switch_gid"), {}
                )
            groups = routes.setdefault(row.key("ip_version"), {})
            sources = groups.setdefault(row.key("gaddr", IP_ADDRESS), {})
            source = row.key("saddr", IP_ADDRESS)
            add(sources, source, row.entry(Route, counter_data=counter_data), row.line)
        while device := lines.take(rf"dev_id:\s*(?:({IDENTIFIER})|{PLACEHOLDER})"):
            if device[1]:
                result.setdefault("dev_ids", []).append(device[1])
        lines.finish()
        return result
