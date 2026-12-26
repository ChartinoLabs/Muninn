"""Parse IOS-XE QFP NAT EDM and port allocation statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._nat64 import MISSING, NUMBER, missing, numbers
from muninn.parsers.iosxe._qfp_nat import HEX, Protocol, VrfId, fields, records
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_nat_datapath_port import (  # noqa: E501
        ShowPlatformHardwareQfpActiveFeatureNatDatapathPortResultWithNulls,
    )


GlobalAddress = Annotated[str, SchemaDoc("Global IPv4 address used for overload.")]


class BitStats(TypedDict):
    """Port bitmap scan statistics."""

    first_word: NotRequired[int]
    scan: NotRequired[int]
    scanread: NotRequired[int]


class Overload(TypedDict):
    """Port limits and usage for one overloaded address and protocol."""

    pool_id: NotRequired[str]
    mapping_id: NotRequired[str]
    flags: NotRequired[str]
    max_ports_lo: NotRequired[int]
    max_ports_hi: NotRequired[int | str]
    ports_allocated_nat: NotRequired[int]
    ports_used_lo: NotRequired[int]
    ports_used_hi: NotRequired[int]
    ports_free_lo: NotRequired[int]
    ports_free_hi: NotRequired[int]


class ShowPlatformHardwareQfpActiveFeatureNatDatapathPortResult(TypedDict):
    """Port lists and optional interface overload records by VRF."""

    static_portlist: NotRequired[list[int]]
    bit_stats: NotRequired[BitStats]
    alg_ports: NotRequired[dict[Protocol, list[int]]]
    high_range_ports: NotRequired[dict[Protocol, list[int]]]
    if_overload: NotRequired[dict[VrfId, dict[GlobalAddress, dict[Protocol, Overload]]]]


_BITS = re.compile(
    rf"Bit stats: 1stword (?P<first_word>{NUMBER}) scan (?P<scan>{NUMBER}) "
    rf"scanread (?P<scanread>{NUMBER})"
)
_PORTS = re.compile(r"(\S+) (ALG|high range) Ports:(?: (.+))?")
_OVERLOAD = re.compile(
    rf"IF Overload gaddr ({IPV4_ADDRESS}) Proto (\S+) "
    rf"PoolID (?P<pool_id>{HEX}|{MISSING}) MappingID (?P<mapping_id>{HEX}|{MISSING}) "
    rf"VrfID (?P<vrf>\d+) Flags\s*(?P<flags>{HEX}|{MISSING})"
    rf"(?: Max ports could be available:\s*lo (?P<max_ports_lo>{NUMBER}) "
    rf"hi (?P<max_ports_hi>\d+k|{NUMBER}) "
    rf"Ports allocated\(NAT\): (?P<ports_allocated_nat>{NUMBER}))?"
    rf"(?: Ports used: lo (?P<ports_used_lo>{NUMBER}) hi (?P<ports_used_hi>{NUMBER}) "
    rf"Ports free: lo (?P<ports_free_lo>{NUMBER}) hi (?P<ports_free_hi>{NUMBER}))?"
)


def _read_overload(result: dict, row: re.Match[str]) -> None:
    entry = fields(row, exclude=("vrf",))
    addresses = result.setdefault("if_overload", {}).setdefault(row["vrf"], {})
    add(addresses.setdefault(row[1], {}), row[2], entry, row[0])


def _read_ports(result: dict, row: re.Match[str]) -> None:
    protocol, kind, ports = row.groups()
    key = "alg_ports" if kind == "ALG" else "high_range_ports"
    if ports and missing(ports):
        return
    values = [port for port in re.findall(CELL, ports or "") if not missing(port)]
    if not all(port.isdecimal() for port in values):
        raise ValueError(f"Invalid port list: {row[0]}")
    add(result.setdefault(key, {}), protocol, [int(port) for port in values], row[0])


@register(OS.CISCO_IOSXE, "show platform hardware qfp active feature nat datapath edm")
@register(OS.CISCO_IOSXE, "show platform hardware qfp active feature nat datapath port")
class ShowPlatformHardwareQfpActiveFeatureNatDatapathPortParser(
    BaseParser[
        ShowPlatformHardwareQfpActiveFeatureNatDatapathPortResult,
        "ShowPlatformHardwareQfpActiveFeatureNatDatapathPortResultWithNulls",
    ]
):
    """Parse QFP NAT EDM and port allocation statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareQfpActiveFeatureNatDatapathPortResult:
        """Read the shared port lists and any interface overload blocks."""
        result: dict = {}
        lines = records(output, "Max ports ", "Ports used:")
        for line in lines:
            if line == "Static Portlist:":
                end = next(lines, "")
                if end != "End Static Portlist":
                    raise ValueError(f"Unexpected static port list row: {end}")
                add(result, "static_portlist", [], line)
            elif bits := _BITS.fullmatch(line):
                add(result, "bit_stats", numbers(**bits.groupdict()), line)
            elif ports := _PORTS.fullmatch(line):
                _read_ports(result, ports)
            elif row := _OVERLOAD.fullmatch(line):
                _read_overload(result, row)
            else:
                raise ValueError(f"Invalid NAT port row: {line}")
        if not result:
            raise ValueError("Missing NAT port information")
        return cast(ShowPlatformHardwareQfpActiveFeatureNatDatapathPortResult, result)
