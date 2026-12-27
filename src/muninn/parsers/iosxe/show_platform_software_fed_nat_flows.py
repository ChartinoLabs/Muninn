"""Parse IOS-XE FED NAT flows."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import NUMBER
from ._fed_access import VrfId, fed_lines
from ._fed_route_nat import nat_rows, total
from ._fields import add

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_nat_flows import (
        ShowFedNatFlowsResultWithNulls,
    )


FlowId = Annotated[str, SchemaDoc("NAT flow ID.")]


class Endpoint(TypedDict):
    """One address and port in a NAT flow."""

    ip: str
    port: NotRequired[int]


class Flow(TypedDict, total=False):
    """Inside and outside addresses before and after translation."""

    protocol: str
    inside_local: Endpoint
    inside_global: Endpoint
    outside_local: Endpoint
    outside_global: Endpoint


class ShowFedNatFlowsResult(TypedDict):
    """Flows by VRF and flow ID."""

    vrfs: dict[VrfId, dict[FlowId, Flow]]
    number_of_flows: NotRequired[int]


def _endpoint(value: str) -> Endpoint:
    match = re.fullmatch(rf"({IPV4_ADDRESS})\s*:\s*({NUMBER})?", value)
    if not match:
        raise ValueError(f"Invalid endpoint: {value}")
    endpoint = Endpoint(ip=match[1])
    if match[2] and match[2].isdecimal():
        endpoint["port"] = int(match[2])
    return endpoint


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) nat flows",
    doc_template="show platform software fed switch <switch> nat flows",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) nat flows",
    doc_template="show platform software fed <mode> nat flows",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) nat flows "
    r"(?P<flow_based_on>[^\s|]+) (?P<flow_based_on_value>[^\s|]+)",
    doc_template="show platform software fed switch <switch> nat flows "
    "<flow-based-on> <flow-based-on-value>",
)
class ShowFedNatFlowsParser(
    BaseParser[ShowFedNatFlowsResult, "ShowFedNatFlowsResultWithNulls"]
):
    """Parse FED NAT flows."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedNatFlowsResult:
        """Read NAT flows."""
        lines = fed_lines(output)
        result = ShowFedNatFlowsResult(vrfs={})
        for row in nat_rows(
            lines,
            "Flow ID | VRF | Protocol | IL_IP : Port | "
            "IG_IP : Port | OL_IP : Port | OG_IP : Port |",
            "id vrf protocol inside_local inside_global outside_local outside_global",
        ):
            flows = result["vrfs"].setdefault(row.key("vrf"), {})
            key = row.key("id")
            flow = row.entry(
                Flow,
                inside_local=_endpoint,
                inside_global=_endpoint,
                outside_local=_endpoint,
                outside_global=_endpoint,
            )
            add(flows, key, flow, row.line)
        count = total(lines, "Flows", populated=bool(result["vrfs"]))
        if count is not None:
            result["number_of_flows"] = count
        lines.finish()
        return result
