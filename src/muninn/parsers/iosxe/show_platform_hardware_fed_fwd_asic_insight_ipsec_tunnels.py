"""Parse IOS-XE FED Insight IPsec tunnels."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import (
    MODE,
    MODE_DOC,
    SWITCH,
    SWITCH_DOC,
    associations,
    device_id,
    insight_lines,
    table,
)
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_ipsec_tunnels import (  # noqa: E501
        ShowFedInsightIpsecTunnelsResultWithNulls,
    )


TunnelGid = Annotated[str, SchemaDoc("Tunnel global ID.")]


class Tunnel(TypedDict):
    """IPsec tunnels."""

    local_ip_prefix: NotRequired[str]
    remote_ip: NotRequired[str]
    underlay_vrf: NotRequired[str]
    overlay_vrf: NotRequired[str]
    ingress_session_oid: NotRequired[str]
    ingress_sa_spi: NotRequired[list[str]]
    egress_session_oid: NotRequired[str]
    egress_sa_spi: NotRequired[list[str]]


class ShowFedInsightIpsecTunnelsResult(TypedDict):
    """IPsec tunnels."""

    device_id: NotRequired[str]
    tunnels: dict[TunnelGid, Tunnel]


_HEADER = (
    "tunnel_gid local_ip_prefix remote_ip underlay_vrf overlay_vrf "
    "ingress_session_oid ingress_sa_spi egress_session_oid egress_sa_spi"
)


@register(
    OS.CISCO_IOSXE, SWITCH + r"ipsec_tunnels", doc_template=SWITCH_DOC + "ipsec_tunnels"
)
@register(
    OS.CISCO_IOSXE, MODE + r"ipsec_tunnels", doc_template=MODE_DOC + "ipsec_tunnels"
)
class ShowFedInsightIpsecTunnelsParser(
    BaseParser[
        ShowFedInsightIpsecTunnelsResult, "ShowFedInsightIpsecTunnelsResultWithNulls"
    ]
):
    """Parse FED Insight IPsec tunnels."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightIpsecTunnelsResult:
        """Read the reported IPsec tunnels."""
        lines = insight_lines(output)
        identifier = device_id(lines)
        tunnels: dict[str, Tunnel] = {}
        for row in table(lines, _HEADER):
            gid = row.key("tunnel_gid")
            entry = row.entry(
                Tunnel, ingress_sa_spi=associations, egress_sa_spi=associations
            )
            add(tunnels, gid, entry, row.line)
        lines.finish()
        result = ShowFedInsightIpsecTunnelsResult(tunnels=tunnels)
        if identifier is not None:
            result["device_id"] = identifier
        return result
