"""Parse IOS-XE QFP NAT pools and allocation blocks."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, named_blocks
from muninn.parsers.iosxe._nat64 import MISSING, NUMBER, match_row, missing
from muninn.parsers.iosxe._qfp_nat import HEX, Protocol, VrfId, fields, records
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_nat_datapath_pool import (  # noqa: E501
        ShowPlatformHardwareQfpActiveFeatureNatDatapathPoolResultWithNulls,
    )


PoolId = Annotated[str, SchemaDoc("NAT pool ID.")]
FirstAddress = Annotated[str, SchemaDoc("First address in a pool block.")]
AllocatedAddress = Annotated[
    str, SchemaDoc("First address on an allocated address row.")
]


class AddressBlock(TypedDict):
    """Range end and linked block information."""

    end: str
    flags: NotRequired[str]
    next: NotRequired[str]
    prev: NotRequired[str]


class Allocation(TypedDict):
    """Allocated address details, including the unlabeled second address."""

    second_address: str
    refcnt: NotRequired[int]
    flags: NotRequired[str]
    next: NotRequired[str]
    pat_index: NotRequired[int]


class Pool(TypedDict):
    """Pool settings, address blocks, and allocations."""

    type: NotRequired[int | str]
    addroute: NotRequired[int | str]
    mask: NotRequired[str]
    allocated: NotRequired[int]
    misses: NotRequired[int]
    rotary_idx: NotRequired[str]
    ahash_sz: NotRequired[int]
    size: NotRequired[int]
    max_pat_hash_size: NotRequired[int]
    next: NotRequired[str]
    hash_index: NotRequired[str]
    hilo_ports: NotRequired[str]
    pool_mem: NotRequired[str]
    flags: NotRequired[str]
    pool_name: NotRequired[str]
    pat_wl: NotRequired[int]
    no_ports_wl: NotRequired[int]
    num_maps: NotRequired[int]
    num_overload_maps: NotRequired[int]
    port_used: NotRequired[dict[Protocol, int]]
    conf_blocks: NotRequired[dict[FirstAddress, AddressBlock]]
    pat_blocks: NotRequired[dict[Protocol, dict[FirstAddress, AddressBlock]]]
    allocated_addresses: NotRequired[dict[VrfId, dict[AllocatedAddress, Allocation]]]


class ShowPlatformHardwareQfpActiveFeatureNatDatapathPoolResult(TypedDict):
    """NAT pools by VRF and pool ID."""

    vrfs: dict[VrfId, dict[PoolId, Pool]]


_PORT_COUNT = rf"(\S+) ({NUMBER})"
_POOL = (
    rf"pool_id (\d+) type (?P<type>{MISSING}|\S+) addroute (?P<addroute>{MISSING}|\S+) "
    rf"mask (?P<mask>{HEX}|{MISSING}) allocated (?P<allocated>{NUMBER}) "
    rf"misses (?P<misses>{NUMBER}) rotary idx (?P<rotary_idx>{HEX}|{MISSING}) "
    rf"ahash sz (?P<ahash_sz>{NUMBER}) size (?P<size>{NUMBER}) "
    rf"max_pat_hash_size (?P<max_pat_hash_size>{NUMBER}) "
    rf"next (?P<next>{HEX}|{MISSING}) "
    rf"hash_index (?P<hash_index>{HEX}|{MISSING}), "
    rf"hilo ports (?P<hilo_ports>{HEX}|{MISSING}) "
    rf"pool mem (?P<pool_mem>{HEX}|{MISSING}) flags (?P<flags>{HEX}|{MISSING}) "
    rf"pool_name: (?P<pool_name>{MISSING}|\S+) pat_wl (?P<pat_wl>{NUMBER}) "
    rf"no_ports_wl (?P<no_ports_wl>{NUMBER}) num_maps (?P<num_maps>{NUMBER}) "
    rf"num_overload_maps (?P<num_overload_maps>{NUMBER}) vrf (?P<vrf>{HEX})"
    rf"(?: port_used (?P<usage>{_PORT_COUNT}(?: {_PORT_COUNT})*))?"
)
_SECTION = re.compile(r"(Conf block|\S+ PAT block|Alloced addr) info")
_BLOCK = re.compile(
    rf"start ({IPV4_ADDRESS}) end (?P<end>{IPV4_ADDRESS}) "
    rf"flags (?P<flags>{HEX}|{MISSING}) next (?P<next>{HEX}|{MISSING}) "
    rf"prev (?P<prev>{HEX}|{MISSING})"
)
_ALLOC = re.compile(
    rf"addr ({IPV4_ADDRESS}) (?P<second_address>{IPV4_ADDRESS}) "
    rf"refcnt (?P<refcnt>{NUMBER}) flags (?P<flags>{HEX}|{MISSING}) "
    rf"vrfid (?P<vrf>\d+) next (?P<next>{HEX}|{MISSING}) "
    rf"pat_index (?P<pat_index>{NUMBER})"
)


def _read_pool(header: re.Match[str]) -> Pool:
    pool = cast(Pool, fields(header, "pool_name", exclude=("vrf", "usage")))
    for protocol, count in re.findall(_PORT_COUNT, header["usage"] or ""):
        if not missing(count):
            add(pool.setdefault("port_used", {}), protocol, int(count), header[0])
    return pool


def _read_section(pool: Pool, name: str, rows: list[str]) -> None:
    if name == "Alloced addr":
        addresses = pool.setdefault("allocated_addresses", {})
        for line in rows:
            row = match_row(_ALLOC, line)
            entry = cast(Allocation, fields(row, exclude=("vrf",)))
            add(addresses.setdefault(row["vrf"], {}), row[1], entry, line)
        return
    ranges: dict[str, AddressBlock] = {}
    for line in rows:
        row = match_row(_BLOCK, line)
        add(ranges, row[1], cast(AddressBlock, fields(row)), line)
    if name == "Conf block":
        pool["conf_blocks"] = ranges
    else:
        pool.setdefault("pat_blocks", {})[name.removesuffix(" PAT block")] = ranges


@register(OS.CISCO_IOSXE, "show platform hardware qfp active feature nat datapath pool")
class ShowPlatformHardwareQfpActiveFeatureNatDatapathPoolParser(
    BaseParser[
        ShowPlatformHardwareQfpActiveFeatureNatDatapathPoolResult,
        "ShowPlatformHardwareQfpActiveFeatureNatDatapathPoolResultWithNulls",
    ]
):
    """Parse QFP NAT pools and allocation blocks."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareQfpActiveFeatureNatDatapathPoolResult:
        """Scope each configuration, PAT, and address section to its pool."""
        output = re.sub(r"pool_name:\s+", "pool_name: ", output)
        output = re.sub(r"(pool_name: \S+)\r?\n\s*(\S+ pat_wl )", r"\1\2", output)
        lines = list(records(output, "pool_name:", "pat_wl ", "port_used "))
        vrfs: dict[str, dict[str, Pool]] = {}
        for header, body in blocks(lines, _POOL):
            pool = _read_pool(header)
            if body:
                for name, rows in named_blocks(body, _SECTION).items():
                    _read_section(pool, name, rows)
            add(vrfs.setdefault(header["vrf"], {}), header[1], pool, header[0])
        if not vrfs:
            raise ValueError("Missing NAT pools")
        return ShowPlatformHardwareQfpActiveFeatureNatDatapathPoolResult(vrfs=vrfs)
