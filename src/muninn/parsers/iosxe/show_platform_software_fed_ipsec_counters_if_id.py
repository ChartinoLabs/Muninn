"""Parse IOS-XE FED IPsec counters by interface."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fed_access import AsicId, table_rows
from ._fed_ifm import IfId, entry
from ._fields import add, cli_lines, counter_fields
from ._security import Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_ipsec_counters_if_id import (
        ShowFedIpsecCountersIfIdResultWithNulls,
    )


FlowId = Annotated[str, SchemaDoc("IPsec flow ID.")]
SaIndex = Annotated[str, SchemaDoc("Security association index.")]


class SaStats(TypedDict, total=False):
    """SA counters on one ASIC."""

    packet_format_check_error: int
    invalid_sa: int
    auth_fail: int
    sequence_number_overflows: int
    anti_replay_fail: int
    packet_count: int
    byte_count: int


class Flow(TypedDict, total=False):
    """Flow attributes and SA statistics from either counter layout."""

    status: str
    vrf: str
    spi: str
    fvrf_id: str
    ivrf_id: str
    sa_bytes: int
    sa_packets: int
    control_packets: int
    error_packets: int
    auth_error_packets: int
    invalid_sa_packets: int
    late_packets: int
    sa_indices: dict[SaIndex, dict[AsicId, SaStats]]


class Interface(TypedDict):
    """IPsec metadata and directional flows."""

    interface: NotRequired[str]
    sadb_id: NotRequired[str]
    flags: NotRequired[str]
    fvrf: NotRequired[str]
    ivrf: NotRequired[str]
    sec_switch: NotRequired[str]
    sec_asic: NotRequired[str]
    inbound: NotRequired[dict[FlowId, Flow]]
    outbound: NotRequired[dict[FlowId, Flow]]


class ShowFedIpsecCountersIfIdResult(TypedDict):
    """Statistics by interface ID."""

    interfaces: dict[IfId, Interface]


_SA_COUNTERS = {
    "Packet Format Check Error": "packet_format_check_error",
    "Invalid SA": "invalid_sa",
    "Auth Fail": "auth_fail",
    "Sequence Number Overflows": "sequence_number_overflows",
    "Anti-Replay Fail": "anti_replay_fail",
    "Packet Count": "packet_count",
    "Byte Count": "byte_count",
}
_FLOW_COUNTERS = {
    "SA Bytes": "sa_bytes",
    "SA Packets": "sa_packets",
    "Control Packets": "control_packets",
    "Error Packets": "error_packets",
    "Auth Error Packets": "auth_error_packets",
    "Invalid SA Packets": "invalid_sa_packets",
    "Late Packets": "late_packets",
}


def _counters(lines: Lines, labels: dict[str, str]) -> dict[str, int]:
    rows = []
    while lines.next_line.partition(":")[0] in labels:
        rows.append(lines.rows.popleft())
    if not rows:
        raise ValueError(f"Expected IPsec counters, got: {lines.next_line}")
    return counter_fields(rows, labels)


def _flow_info(lines: Lines, direction: str) -> dict[str, Flow]:
    flows: dict[str, Flow] = {}
    if lines.take(rf"No {direction} Flow Info for if-id"):
        return flows
    for row in table_rows(
        lines, rf"{direction} Flow Info for flow id: (\d+)(?: (.+))?"
    ):
        flow = Flow()
        if row[2] and has_value(row[2]):
            flow["status"] = row[2]
        if vrfs := lines.take(r"FVRF ID: (\S+)\s+IVRF ID: (\S+)"):
            flow.update(entry(Flow, "fvrf_id ivrf_id", list(vrfs.groups()), vrfs[0]))
        while sa := lines.take(r"SA Index: (\d+)"):
            asics: dict[str, SaStats] = {}
            for asic in table_rows(lines, r"Asic Instance (\d+): SA Stats"):
                stats = cast(SaStats, _counters(lines, _SA_COUNTERS))
                add(asics, asic[1], stats, asic[0])
            add(flow.setdefault("sa_indices", {}), sa[1], asics, sa[0])
        add(flows, row[1], flow, row[0])
    return flows


def _flows(lines: Lines, direction: str) -> dict[str, Flow]:
    flows: dict[str, Flow] = {}
    status = lines.value(rf"(.+) {direction} Flow:")
    vrf = lines.value(r"VRF: (.+)")
    for row in table_rows(
        lines, rf"{direction} Flow ID: (\d+)\s+SPI: (\S+)(?: \((.+)\))?"
    ):
        flow = Flow()
        if has_value(row[2]):
            flow["spi"] = row[2]
        if vrf:
            flow["vrf"] = vrf
        if row[3] and has_value(row[3]):
            flow["status"] = row[3]
        elif status:
            flow["status"] = status
        if lines.next_line.partition(":")[0] in _FLOW_COUNTERS:
            flow.update(cast(Flow, _counters(lines, _FLOW_COUNTERS)))
        add(flows, row[1], flow, row[0])
    return flows


def _has_flows(lines: Lines, direction: str) -> bool:
    # With no status heading the direction follows the optional VRF line.
    line = lines.next_line
    if line.startswith("VRF:") and len(lines.rows) > 1:
        line = lines.rows[1]
    return bool(re.fullmatch(rf".+ {direction} Flow:|{direction} Flow ID: .+", line))


def _ipsec(lines: Lines, name: str) -> Interface:
    data = Interface()
    if has_value(name):
        data["interface"] = canonical_interface_name(name, os=OS.CISCO_IOSXE)
    if sadb := lines.value("SADB ID: (.+)"):
        data["sadb_id"] = sadb
    if flags := lines.value("Flags: (.+)"):
        data["flags"] = flags
    if vrf := lines.take(r"FVRF: (\S+)\s+IVRF: (\S+)"):
        data.update(entry(Interface, "fvrf ivrf", list(vrf.groups()), vrf[0]))
    if sec := lines.take(r"Sec Switch: (\S+)\s+Sec ASIC: (\S+)"):
        data.update(entry(Interface, "sec_switch sec_asic", list(sec.groups()), sec[0]))
    if _has_flows(lines, "Inbound"):
        data["inbound"] = _flows(lines, "Inbound")
    if _has_flows(lines, "Outbound"):
        data["outbound"] = _flows(lines, "Outbound")
    return data


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ipsec counters if-id "
    r"all",
    doc_template="show platform software fed switch <switch> ipsec counters if-id all",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ipsec counters if-id all",
    doc_template="show platform software fed <mode> ipsec counters if-id all",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ipsec counters if-id "
    r"(?P<if_id>(?!all\b)[^\s|]+)",
    doc_template="show platform software fed switch <switch> ipsec counters if-id "
    "<if-id>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ipsec counters if-id "
    r"(?P<if_id>(?!all\b)[^\s|]+)",
    doc_template="show platform software fed <mode> ipsec counters if-id <if-id>",
)
class ShowFedIpsecCountersIfIdParser(
    BaseParser[
        ShowFedIpsecCountersIfIdResult, "ShowFedIpsecCountersIfIdResultWithNulls"
    ]
):
    """Parse FED IPsec counters by interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedIpsecCountersIfIdResult:
        """Read IPsec counters by interface."""
        lines = Lines.from_rows(
            [row for row in cli_lines(output) if not re.fullmatch(r"#{3,}|-{3,}", row)]
        )
        result = ShowFedIpsecCountersIfIdResult(interfaces={})
        while lines.rows:
            if row := lines.take(r"IPSec Stats for if-id (\S+) \((\S+)\)"):
                data = _ipsec(lines, row[2])
            else:
                row = lines.expect(r"Flow Stats for if-id (\S+)")
                data = Interface()
                if lines.next_line.startswith(("No Inbound ", "Inbound ")):
                    data["inbound"] = _flow_info(lines, "Inbound")
                if lines.next_line.startswith(("No Outbound ", "Outbound ")):
                    data["outbound"] = _flow_info(lines, "Outbound")
                if not data:
                    raise ValueError(f"Missing IPsec flows before: {lines.next_line}")
            add(result["interfaces"], row[1], data, row[0])
        if not result["interfaces"]:
            raise ValueError("Missing IPsec interface statistics")
        return result
