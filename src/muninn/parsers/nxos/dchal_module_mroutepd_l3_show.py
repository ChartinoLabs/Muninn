"""Parse NX-OS multicast forwarding records and slice lists."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines, placeholder
from muninn.parsers.nxos._fields import field_value
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import GroupAddress, SchemaDoc, SourceAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.dchal_module_mroutepd_l3_show import (
        DchalModuleMroutepdL3ShowResultWithNulls,
    )


VrfBd = Annotated[str, SchemaDoc("VRF bridge domain.")]
GroupLength = Annotated[str, SchemaDoc("Group prefix length.")]
BridgeDomain = Annotated[str, SchemaDoc("MET bridge domain number.")]


class MetEntry(TypedDict):
    """Multicast expansion table entry."""

    outer_bd: int
    mc_idx: int
    slice_list: list[str]


class CscaleData(TypedDict, total=False):
    """Hardware forwarding indexes, flags, and replication data."""

    s_index: int
    g_index: int
    sg_index: int
    g_l2ptr: int
    sg_l2ptr: int
    g_mcinfo_fp: int
    sg_mcinfo_fp: int
    sg_fp: int
    min_mtu: int
    mtu_idx: int
    sg_hash_idx: int
    sg_hit_idx: int
    met_ptr: int
    rpf_if: int
    rpf_fail_send_to_sup: bool
    no_dc_sup_redirect: bool
    drop: bool
    wildcard: bool
    slot: int
    met_list: dict[BridgeDomain, MetEntry]


class Route(TypedDict):
    """Route reply and platform data."""

    rv_message: str
    s_len: NotRequired[int]
    cscale_data: CscaleData


class DchalModuleMroutepdL3ShowResult(TypedDict):
    """Routes by VRF BD, group, group length, and source."""

    vrf_bds: dict[
        VrfBd, dict[GroupAddress, dict[GroupLength, dict[SourceAddress, Route]]]
    ]


def _section(rows: Iterator[str], name: str) -> Iterator[str]:
    for row in rows:
        if row == "}":
            return
        yield row
    raise ValueError(f"Unterminated {name}")


def _met(rows: Iterator[str]) -> tuple[str, MetEntry]:
    data: dict[str, int] = {}
    slices: list[str] = []
    for row in _section(rows, "met_list"):
        if row == "met_slice_list {":
            for item in _section(rows, "met_slice_list"):
                if not (m := re.fullmatch(r'slice_list: "([^"]+)"', item)):
                    raise ValueError(f"Invalid slice: {item}")
                slices.append(m[1])
        elif m := re.fullmatch(r"(bd_num|outer_bd|mc_idx): (\d+)", row):
            insert(data, m[1], int(m[2]), row)
        else:
            raise ValueError(f"Invalid MET entry: {row}")
    if len(data) != 3 or not slices:
        raise ValueError(f"Incomplete MET entry: {data}")
    return str(data["bd_num"]), MetEntry(
        outer_bd=data["outer_bd"], mc_idx=data["mc_idx"], slice_list=slices
    )


def _cscale(rows: Iterator[str]) -> CscaleData:
    data: dict[str, object] = {}
    met: dict[str, MetEntry] = {}
    for row in _section(rows, "cscale_data"):
        if row == "met_list {":
            bd, entry = _met(rows)
            insert(met, bd, entry, row)
        else:
            key, value = field_value(row)
            kind = CscaleData.__annotations__.get(key)
            if kind in (bool, int) and placeholder(value):
                continue
            if kind is bool and value in ("true", "false"):
                insert(data, key, value == "true", row)
            elif kind is int and value.isdecimal():
                insert(data, key, int(value), row)
            else:
                raise ValueError(f"Invalid cscale field: {row}")
    if met:
        data["met_list"] = met
    if not data:
        raise ValueError("Empty cscale_data")
    return cast(CscaleData, data)


def _read_route(rows: Iterator[str], result: DchalModuleMroutepdL3ShowResult) -> None:
    message = next(rows, "")
    start = next(rows, "")
    if not (m := re.fullmatch(r'rv_message: "(.+)"', message)) or start != "pd_data {":
        raise ValueError(f"Invalid route header: {message} {start}")
    data: dict[str, str] = {}
    hardware = None
    for row in _section(rows, "pd_data"):
        if row == "cscale_data {" and hardware is None:
            hardware = _cscale(rows)
        elif field := re.fullmatch(rf'(g_ip_addr|s_ip_addr): "({IPV4_ADDRESS})"', row):
            insert(data, field[1], field[2], row)
        elif row.startswith("s_len: ") and placeholder(row[7:]):
            continue
        elif field := re.fullmatch(r"(g_len|s_len|vrf_bd): (\d+)", row):
            insert(data, field[1], field[2], row)
        else:
            raise ValueError(f"Invalid route data: {row}")
    end = next(rows, "")
    if (
        end != "}"
        or not hardware
        or not {"g_ip_addr", "g_len", "s_ip_addr", "vrf_bd"} <= data.keys()
    ):
        raise ValueError(f"Incomplete multicast route: {data} {end}")
    route = Route(rv_message=m[1], cscale_data=hardware)
    if "s_len" in data:
        route["s_len"] = int(data["s_len"])
    groups = result["vrf_bds"].setdefault(data["vrf_bd"], {})
    sources = groups.setdefault(data["g_ip_addr"], {}).setdefault(data["g_len"], {})
    insert(sources, data["s_ip_addr"], route, str(data))


@register(
    OS.CISCO_NXOS,
    r'dchal module (?P<module>\d+) "mroutepd l3 show"',
    doc_template='dchal module <module> "mroutepd l3 show"',
)
class DchalModuleMroutepdL3ShowParser(
    BaseParser[
        DchalModuleMroutepdL3ShowResult, "DchalModuleMroutepdL3ShowResultWithNulls"
    ]
):
    """Parse multicast forwarding records and slice lists."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.MULTICAST}
    )

    @classmethod
    def parse(cls, output: str) -> DchalModuleMroutepdL3ShowResult:
        """Parse the CLI output."""
        rows = lines(output, r'dchal module \d+ "mroutepd l3 show"')
        first = next(rows, "")
        if first != "Executing: mroutepd l3 show":
            raise ValueError(f"Expected mroutepd execution header: {first}")
        result: DchalModuleMroutepdL3ShowResult = {"vrf_bds": {}}
        for row in rows:
            if row != "all_mcast_pd_routes {":
                raise ValueError(f"Expected multicast route: {row}")
            _read_route(rows, result)
        if not result["vrf_bds"]:
            raise ValueError("No multicast routes")
        return result
