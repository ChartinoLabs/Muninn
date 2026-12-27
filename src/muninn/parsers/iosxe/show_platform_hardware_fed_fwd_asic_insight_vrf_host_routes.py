"""Parse IOS-XE FED Insight VRF host routes."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import (
    SWITCH,
    SWITCH_DOC,
    IpVersion,
    VrfGid,
    rows,
)
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import IP_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_vrf_host_routes import (  # noqa: E501
        ShowFedInsightVrfHostRoutesResultWithNulls,
    )


HostAddress = Annotated[str, SchemaDoc("Host IP address.")]


class Host(TypedDict):
    """VRF host routes."""

    vrf_cookie: NotRequired[str]
    l3_port_gid: NotRequired[str]
    l3_port_type: NotRequired[str]
    dest_mac_address: NotRequired[str]


class ShowFedInsightVrfHostRoutesResult(TypedDict):
    """VRF host routes."""

    vrfs: dict[VrfGid, dict[IpVersion, dict[HostAddress, Host]]]


_HEADER = (
    "vrf_gid vrf_cookie l3_port_gid l3_port_type ip_version ip_address dest_mac_address"
)


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"vrf_host_routes",
    doc_template=SWITCH_DOC + "vrf_host_routes",
)
class ShowFedInsightVrfHostRoutesParser(
    BaseParser[
        ShowFedInsightVrfHostRoutesResult, "ShowFedInsightVrfHostRoutesResultWithNulls"
    ]
):
    """Parse FED Insight VRF host routes."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightVrfHostRoutesResult:
        """Read the reported VRF host routes."""
        vrfs: dict[str, dict[str, dict[str, Host]]] = {}
        for row in rows(output, _HEADER):
            entries = vrfs.setdefault(row.key("vrf_gid"), {}).setdefault(
                row.key("ip_version"), {}
            )
            key = row.key("ip_address", IP_ADDRESS)
            add(entries, key, row.entry(Host), row.line)
        return {"vrfs": vrfs}
