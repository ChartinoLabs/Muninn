"""Parse IOS-XE show platform hardware cpp active feature nat datapath pool output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import NUMBER, PLACEHOLDER
from ._fields import CELL, add, blocks, cli_lines, counter_value, is_placeholder

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_cpp_active_feature_nat_datapath_pool import (  # noqa: E501
        ShowPlatformHardwareCppActiveFeatureNatDatapathPoolResultWithNulls,
    )


VrfHandle = Annotated[str, SchemaDoc("VRF handle printed in the pool header.")]
PoolId = Annotated[str, SchemaDoc("NAT pool ID.")]
Protocol = Annotated[str, SchemaDoc("PAT protocol name.")]
StartAddress = Annotated[str, SchemaDoc("First address of the block.")]
VrfId = Annotated[str, SchemaDoc("VRF ID printed for the allocated address.")]
Address = Annotated[str, SchemaDoc("Allocated IP address.")]
SecondAddress = Annotated[
    str, SchemaDoc("Second address in the allocated address pair.")
]


class AddressBlock(TypedDict, total=False):
    """Address range and linked list pointers."""

    end: str
    flags: str
    next: str
    prev: str


class Allocation(TypedDict, total=False):
    """Reference count and PAT data for an address pair."""

    refcount: int
    flags: str
    next: str
    pat_index: int


class Pool(TypedDict, total=False):
    """Pool parameters, configured and PAT blocks, and allocated addresses."""

    type: str
    addroute: int
    mask: str
    allocated: int
    misses: int
    rotary_index: str
    ahash_size: int
    size: int
    max_pat_hash_size: int
    next: str
    hash_index: str
    hilo_ports: str
    pool_mem: str
    flags: str
    pool_name: str
    pat_wl: int
    no_ports_wl: int
    num_maps: int
    num_overload_maps: int
    port_used_tcp: int
    port_used_udp: int
    conf_blocks: dict[StartAddress, AddressBlock]
    pat_blocks: dict[Protocol, dict[StartAddress, AddressBlock]]
    allocated_addresses: dict[VrfId, dict[Address, dict[SecondAddress, Allocation]]]


class Vrf(TypedDict):
    """Pools for one VRF handle."""

    pools: dict[PoolId, Pool]


class ShowPlatformHardwareCppActiveFeatureNatDatapathPoolResult(TypedDict):
    """Datapath pools by VRF."""

    vrfs: dict[VrfHandle, Vrf]


_POOL = (
    rf"pool_id (?P<id>\d+) type (?P<type>\S+) addroute (?P<addroute>{NUMBER}) "
    r"mask (?P<mask>\S+) "
    rf"allocated (?P<allocated>{NUMBER}) misses (?P<misses>{NUMBER}) "
    rf"rotary idx (?P<rotary_index>\S+) ahash sz (?P<ahash_size>{NUMBER}) "
    rf"size (?P<size>{NUMBER}) max_pat_hash_size (?P<max_pat_hash_size>{NUMBER}) "
    r"next (?P<next>\S+) hash_index (?P<hash_index>\S+), "
    r"hilo ports (?P<hilo_ports>\S+) "
    r"pool mem (?P<pool_mem>\S+) flags (?P<flags>\S+) pool_name: (?P<pool_name>\S+) "
    rf"pat_wl (?P<pat_wl>{NUMBER}) no_ports_wl (?P<no_ports_wl>{NUMBER}) "
    rf"num_maps (?P<num_maps>{NUMBER}) "
    rf"num_overload_maps (?P<num_overload_maps>{NUMBER}) "
    r"vrf (?P<vrf>\S+) "
    rf"port_used tcp (?P<port_used_tcp>{NUMBER}) udp (?P<port_used_udp>{NUMBER})"
)
_INTEGERS = {
    "addroute",
    "allocated",
    "misses",
    "ahash_size",
    "size",
    "max_pat_hash_size",
    "pat_wl",
    "no_ports_wl",
    "num_maps",
    "num_overload_maps",
    "port_used_tcp",
    "port_used_udp",
}
_SECTION = r"Conf block info|(\S+) PAT block info|Alloced addr info"
_RANGE = re.compile(
    rf"start ({IPV4_ADDRESS}) end ({IPV4_ADDRESS}|{PLACEHOLDER}) "
    rf"flags ({CELL}) next ({CELL}) prev ({CELL})"
)
_ADDRESS = re.compile(
    rf"addr ({IPV4_ADDRESS}) ({IPV4_ADDRESS}) refcnt ({NUMBER}) flags ({CELL}) "
    rf"vrfid (\d+) next ({CELL}) pat_index ({NUMBER})"
)


def _allocation(pool: Pool, line: str) -> None:
    match = _ADDRESS.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid allocated address: {line}")
    address, other, refs, flags, vrf, pointer, index = match.groups()
    entry = Allocation()
    if not is_placeholder(flags):
        entry["flags"] = flags
    if not is_placeholder(pointer):
        entry["next"] = pointer
    if (count := counter_value(refs, line)) is not None:
        entry["refcount"] = count
    if (number := counter_value(index, line)) is not None:
        entry["pat_index"] = number
    allocations = pool.setdefault("allocated_addresses", {}).setdefault(vrf, {})
    add(allocations.setdefault(address, {}), other, entry, line)


def _ranges(lines: list[str]) -> dict[str, AddressBlock]:
    ranges: dict[str, AddressBlock] = {}
    for line in lines:
        if not (match := _RANGE.fullmatch(line)):
            raise ValueError(f"Invalid pool range: {line}")
        start, end, flags, pointer, prev = match.groups()
        block = AddressBlock(end=end, flags=flags, next=pointer, prev=prev)
        add(
            ranges,
            start,
            cast(
                AddressBlock,
                {k: v for k, v in block.items() if not is_placeholder(str(v))},
            ),
            line,
        )
    return ranges


def _details(pool: Pool, lines: list[str]) -> None:
    seen: set[str] = set()
    for heading, rows in blocks(lines, _SECTION):
        if heading[0] in seen or not rows:
            raise ValueError(f"Repeated or empty pool section: {heading[0]}")
        seen.add(heading[0])
        if heading[1]:
            pool.setdefault("pat_blocks", {})[heading[1]] = _ranges(rows)
        elif heading[0] == "Conf block info":
            pool["conf_blocks"] = _ranges(rows)
        else:
            for row in rows:
                _allocation(pool, row)


@register(OS.CISCO_IOSXE, "show platform hardware cpp active feature nat datapath pool")
class ShowPlatformHardwareCppActiveFeatureNatDatapathPoolParser(
    BaseParser[
        ShowPlatformHardwareCppActiveFeatureNatDatapathPoolResult,
        "ShowPlatformHardwareCppActiveFeatureNatDatapathPoolResultWithNulls",
    ]
):
    """Parse show platform hardware cpp active feature nat datapath pool."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareCppActiveFeatureNatDatapathPoolResult:
        """Extract the reported values."""
        vrfs: dict[str, Vrf] = {}
        # A long pool name may wrap before the next label.
        output = re.sub(
            r"(pool_name:\s*\S+)\r?\n\s*(\S+)(?=\s+pat_wl )", r"\1\2", output
        )
        lines = [" ".join(line.split()) for line in cli_lines(output)]
        for header, rows in blocks(lines, _POOL):
            fields = header.groupdict()
            vrf = vrfs.setdefault(fields.pop("vrf"), Vrf(pools={}))
            key = fields.pop("id")
            pool = cast(
                Pool,
                {
                    k: int(v) if k in _INTEGERS else v
                    for k, v in fields.items()
                    if not is_placeholder(v)
                },
            )
            _details(pool, rows)
            add(vrf["pools"], key, pool, header[0])
        if not vrfs:
            raise ValueError("Missing NAT pools")
        return ShowPlatformHardwareCppActiveFeatureNatDatapathPoolResult(vrfs=vrfs)
