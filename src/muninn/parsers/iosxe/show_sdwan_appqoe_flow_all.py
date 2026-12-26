"""Parse IOS-XE show sdwan appqoe flow all output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._evpn import cells
from ._fields import CELL, add, is_placeholder
from ._security import NUMBER, PLACEHOLDER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_appqoe_flow_all import (
        ShowSdwanAppqoeFlowAllResultWithNulls,
    )

ServiceCode = Annotated[str, SchemaDoc("Service abbreviation in the flow legend.")]
VpnId = Annotated[str, SchemaDoc("VPN number.")]
FlowId = Annotated[str, SchemaDoc("AppQoE flow ID.")]


class Flow(TypedDict):
    """Flow endpoints and service codes."""

    source_ip: NotRequired[str]
    source_port: NotRequired[int]
    destination_ip: NotRequired[str]
    destination_port: NotRequired[int]
    service: NotRequired[str]


class ShowSdwanAppqoeFlowAllResult(TypedDict):
    """Active flow count and flows by VPN and flow ID."""

    active_flows: NotRequired[int]
    service_codes: dict[ServiceCode, str]
    vpns: dict[VpnId, dict[FlowId, Flow]]


_ENDPOINT = rf"(?:({IPV4_ADDRESS}|{PLACEHOLDER}):{NUMBER}|{PLACEHOLDER})"


def _flow(row: re.Match[str]) -> Flow:
    entry = Flow()
    if row[3] and not is_placeholder(row[3]):
        entry["source_ip"] = row[3]
    if row[4]:
        entry["source_port"] = int(row[4])
    if row[5] and not is_placeholder(row[5]):
        entry["destination_ip"] = row[5]
    if row[6]:
        entry["destination_port"] = int(row[6])
    if not is_placeholder(row[7]):
        entry["service"] = row[7]
    return entry


@register(OS.CISCO_IOSXE, "show sdwan appqoe flow all")
class ShowSdwanAppqoeFlowAllParser(
    BaseParser[ShowSdwanAppqoeFlowAllResult, "ShowSdwanAppqoeFlowAllResultWithNulls"]
):
    """Parse show sdwan appqoe flow all."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanAppqoeFlowAllResult:
        """Read show sdwan appqoe flow all output."""
        lines = Lines(output, cls.command)
        result = ShowSdwanAppqoeFlowAllResult(service_codes={}, vpns={})
        if (count := lines.number(r"Active Flows:\s*(.+)")) is not None:
            result["active_flows"] = count
        legend = lines.expect(r"\w:[^,\s]+(?:,\s*\w:[^,\s]+)*")
        for item in legend[0].split(","):
            code, service = item.strip().split(":", 1)
            add(result["service_codes"], code, service, legend[0])
        header = lines.expect(
            r"Flow ID\s+VPN\s+Source IP:Port\s+Destination IP:Port\s+Service"
        )
        starts = [
            header[0].index(label)
            for label in ("Flow ID", "VPN", "Source", "Destination", "Service")
        ]
        pattern = re.compile(rf"(\d+)\s+(\d+)\s+{_ENDPOINT}\s+{_ENDPOINT}\s+({CELL})")
        for line in lines.rows:
            row = pattern.fullmatch(line)
            if not row:
                aligned = " ".join(value or "-" for value in cells(line, starts))
                # Resolve interior blanks before treating a short row as
                # two endpoints without a service.
                row = pattern.fullmatch(aligned) or pattern.fullmatch(line + " -")
            if not row:
                raise ValueError(f"Invalid flow: {line}")
            add(result["vpns"].setdefault(row[2], {}), row[1], _flow(row), line)
        if not result["vpns"] and result.get("active_flows") != 0:
            raise ValueError("No AppQoE flows")
        return result
