"""Parse 'show ipv6 pim statistics' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._multicast import COUNT
from muninn.parsers.nxos._routing import blocks, fields, insert, lines_of, present
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ipv6_pim_statistics import (
        ShowIpv6PimStatisticsResultWithNulls,
    )


class RegisterProcessing(TypedDict, total=False):
    """Register counters by direction and group type."""

    registers_sent: int
    registers_received: int
    null_registers_sent: int
    null_registers_received: int
    register_stops_sent: int
    register_stops_received: int
    registers_received_not_rp: int
    registers_received_ssm: int
    registers_received_bidir: int


class BsrProcessing(TypedDict, total=False):
    """Bootstrap and candidate RP counters."""

    bootstraps_sent: int
    bootstraps_received: int
    candidate_rps_sent: int
    candidate_rps_received: int
    bs_from_non_neighbors: int
    bs_from_border_interfaces: int
    bs_length_errors: int
    bs_rpf_failed: int
    bs_received_not_listen_configured: int
    candidate_rps_from_border_interfaces: int
    candidate_rps_received_not_listen_configured: int


class GeneralErrors(TypedDict, total=False):
    """Control-plane and data-plane errors."""

    control_plane_rpf_failure_no_route: int
    data_plane_rpf_failure_no_route: int
    data_plane_no_multicast_state: int
    data_plane_create_route_state_count: int


class Statistics(TypedDict, total=False):
    """PIM counters and last reset for one VRF."""

    last_reset: str
    register_processing: RegisterProcessing
    bsr_processing: BsrProcessing
    general_errors: GeneralErrors


class ShowIpv6PimStatisticsResult(TypedDict):
    """Global PIM statistics by VRF."""

    vrfs: dict[VrfName, Statistics]


_HEADER = re.compile(
    r"PIM Global Counter Statistics for VRF:\s*([^,]+), last reset: (.+)"
)
_SECTION = re.compile(r"(.+?)(?: \(sent/received\))?:")
_REGISTER = (
    rf"Registers: (?P<registers_sent>{COUNT})/(?P<registers_received>{COUNT})",
    r"Null registers: "
    rf"(?P<null_registers_sent>{COUNT})/(?P<null_registers_received>{COUNT})",
    r"Register-Stops: "
    rf"(?P<register_stops_sent>{COUNT})/(?P<register_stops_received>{COUNT})",
    r"Registers received and not RP: (?P<registers_received_not_rp>.+)",
    rf"Registers received for SSM/Bidir groups: (?P<registers_received_ssm>{COUNT})/"
    rf"(?P<registers_received_bidir>{COUNT})",
)
_BSR = (
    rf"Bootstraps: (?P<bootstraps_sent>{COUNT})/(?P<bootstraps_received>{COUNT})",
    r"Candidate-RPs: "
    rf"(?P<candidate_rps_sent>{COUNT})/(?P<candidate_rps_received>{COUNT})",
    r"BSs from non-neighbors: (?P<bs_from_non_neighbors>.+)",
    r"BSs from border interfaces: (?P<bs_from_border_interfaces>.+)",
    r"BS length errors: (?P<bs_length_errors>.+)",
    r"BSs which RPF failed: (?P<bs_rpf_failed>.+)",
    r"BSs received but not listen configured: "
    r"(?P<bs_received_not_listen_configured>.+)",
    r"Cand-RPs from border interfaces: (?P<candidate_rps_from_border_interfaces>.+)",
    r"Cand-RPs received but not listen configured: "
    r"(?P<candidate_rps_received_not_listen_configured>.+)",
)
_ERRORS = (
    r"Control-plane RPF failure due to no route found: "
    r"(?P<control_plane_rpf_failure_no_route>.+)",
    r"Data-plane RPF failure due to no route found: "
    r"(?P<data_plane_rpf_failure_no_route>.+)",
    r"Data-plane no multicast state found: (?P<data_plane_no_multicast_state>.+)",
    r"Data-plane create route state count: (?P<data_plane_create_route_state_count>.+)",
)
_SECTIONS = {
    "Register processing": ("register_processing", RegisterProcessing, _REGISTER),
    "BSR processing": ("bsr_processing", BsrProcessing, _BSR),
    "General errors": ("general_errors", GeneralErrors, _ERRORS),
}


def _statistics(rows: list[str]) -> Statistics:
    result: dict[str, object] = {}
    for section, body in blocks(rows, _SECTION):
        if section[1] not in _SECTIONS:
            raise ValueError(f"Invalid PIM section: {section[0]}")
        key, schema, patterns = _SECTIONS[section[1]]
        counters: dict[str, object] = {}
        converters = {name: int for name in schema.__annotations__}
        for row in body:
            try:
                values = fields(re.split(r",\s+", row), patterns, **converters)
            except ValueError as exc:
                raise ValueError(f"Invalid PIM counters: {row}") from exc
            for name, value in values.items():
                insert(counters, name, value, row)
        insert(result, key, counters, section[0])
    return cast(Statistics, result)


@register(OS.CISCO_NXOS, "show ipv6 pim statistics")
class ShowIpv6PimStatisticsParser(
    BaseParser[ShowIpv6PimStatisticsResult, "ShowIpv6PimStatisticsResultWithNulls"]
):
    """Parse 'show ipv6 pim statistics' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpv6PimStatisticsResult:
        """Parse 'show ipv6 pim statistics' output."""
        vrfs: dict[str, Statistics] = {}
        for header, rows in blocks(lines_of(output), _HEADER):
            stats = _statistics(rows)
            if present(header[2]):
                stats["last_reset"] = header[2]
            insert(vrfs, header[1], stats, header[0])
        return {"vrfs": vrfs}
