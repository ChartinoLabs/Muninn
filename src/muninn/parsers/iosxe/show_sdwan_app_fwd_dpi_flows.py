"""Parse show sdwan app-fwd dpi flows on IOS-XE."""

from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, SourceAddress
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, cli_lines
from ._sdwan import read_properties, read_row
from ._sdwan_tables import unquote

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_app_fwd_dpi_flows import (
        ShowSdwanAppFwdDpiFlowsResultWithNulls,
    )


VpnId = Annotated[str, SchemaDoc("VPN ID.")]
DestinationAddress = Annotated[str, SchemaDoc("Destination IP address.")]
Protocol = Annotated[str, SchemaDoc("IP protocol.")]
SourcePort = Annotated[str, SchemaDoc("Source port.")]
DestinationPort = Annotated[str, SchemaDoc("Destination port.")]
Dscp = Annotated[str, SchemaDoc("Input DSCP.")]


class Flow(TypedDict):
    """Flow attributes, classification, and packet counters."""

    tcp_cntrl_bits: NotRequired[int]
    icmp_opcode: NotRequired[int]
    total_pkts: NotRequired[int]
    total_bytes: NotRequired[int]
    start_time: NotRequired[str]
    egress_intf_name: NotRequired[str]
    ingress_intf_name: NotRequired[str]
    application: NotRequired[str]
    family: NotRequired[str]
    drop_cause: NotRequired[str]
    drop_octets: NotRequired[int]
    drop_packets: NotRequired[int]
    sla_not_met: NotRequired[int]
    color_not_met: NotRequired[int]
    queue_id: NotRequired[int]
    tos: NotRequired[int]
    dscp_output: NotRequired[int]
    sampler_id: NotRequired[int]
    fec_d_pkts: NotRequired[int]
    fec_r_pkts: NotRequired[int]
    pkt_dup_d_pkts_orig: NotRequired[int]
    pkt_dup_d_pkts_dup: NotRequired[int]
    pkt_dup_r_pkts: NotRequired[int]
    pkt_cxp_d_pkts: NotRequired[int]
    traffic_category: NotRequired[int | str]
    service_area: NotRequired[int | str]
    ssl_read_bytes: NotRequired[int]
    ssl_written_bytes: NotRequired[int]
    ssl_en_read_bytes: NotRequired[int]
    ssl_en_written_bytes: NotRequired[int]
    ssl_de_read_bytes: NotRequired[int]
    ssl_de_written_bytes: NotRequired[int]
    ssl_service_type: NotRequired[int | str]
    ssl_traffic_type: NotRequired[int | str]
    ssl_policy_action: NotRequired[int | str]
    appqoe_action: NotRequired[int | str]
    appqoe_sn_ip: NotRequired[str]
    appqoe_pass_reason: NotRequired[int | str]
    appqoe_dre_input_bytes: NotRequired[int]
    appqoe_dre_input_packets: NotRequired[int]
    appqoe_flags: NotRequired[int]


class ShowSdwanAppFwdDpiFlowsResult(TypedDict):
    """Flows grouped by VPN, addresses, IP protocol, ports, and DSCP."""

    vpns: dict[
        VpnId,
        dict[
            SourceAddress,
            dict[
                DestinationAddress,
                dict[
                    Protocol, dict[SourcePort, dict[DestinationPort, dict[Dscp, Flow]]]
                ],
            ],
        ],
    ]


_HEADER = (
    rf"app-fwd cflowd flows vpn (\d+) src-ip ({IPV4_ADDRESS}) dest-ip ({IPV4_ADDRESS}) "
    r"src-port (\d+) dest-port (\d+) dscp (\d+) ip-proto (\S+)"
)
_KINDS = {
    NotRequired[int]: "number",
    NotRequired[int | str]: "number_or_text",
    NotRequired[str]: "text",
}
_FORMATS = {
    key.replace("_", "-"): _KINDS[hint] for key, hint in Flow.__annotations__.items()
}
_FORMATS["appqoe-sn-ip"] = "ip"


def _flow(rows: deque[str]) -> Flow:
    fields = read_properties(rows, _FORMATS)
    for key in ("egress_intf_name", "ingress_intf_name"):
        if key in fields:
            fields[key] = canonical_interface_name(str(fields[key]), os=OS.CISCO_IOSXE)
    if "start_time" in fields:
        fields["start_time"] = unquote(str(fields["start_time"]))
    return cast(Flow, fields)


@register(OS.CISCO_IOSXE, "show sdwan app-fwd dpi flows")
class ShowSdwanAppFwdDpiFlowsParser(
    BaseParser[ShowSdwanAppFwdDpiFlowsResult, "ShowSdwanAppFwdDpiFlowsResultWithNulls"]
):
    """Parse show sdwan app-fwd dpi flows output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanAppFwdDpiFlowsResult:
        """Read the CLI records and reject unexpected rows."""
        rows = deque(cli_lines(output))
        result = ShowSdwanAppFwdDpiFlowsResult(vpns={})
        while rows:
            header = read_row(rows, _HEADER)
            vpn, src, dest, sport, dport, dscp, proto = header.groups()
            sources = result["vpns"].setdefault(vpn, {})
            protocols = sources.setdefault(src, {}).setdefault(dest, {})
            ports = protocols.setdefault(proto, {}).setdefault(sport, {})
            flow = _flow(rows)
            add(ports.setdefault(dport, {}), dscp, flow, header[0])
        if not result["vpns"]:
            raise ValueError("Missing DPI flows")
        return result
