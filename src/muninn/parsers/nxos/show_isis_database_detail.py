"""Parse NX-OS 'show isis database detail' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import IsisInstance, Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._isis import Level, LspId, TopologyId, process_tables
from ._tables import NUMBER, blocks, check_new, fields, insert, present, wrapped

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_isis_database_detail import (
        ShowIsisDatabaseDetailResultWithNulls,
    )


SystemId = Annotated[str, SchemaDoc("IS-IS system and pseudonode identifier.")]
SubTlvType = Annotated[str, SchemaDoc("Unknown sub-TLV type.")]


class Reachability(TypedDict):
    """Prefix metric, flags, and any unknown sub-TLV lengths by type."""

    metric: int
    flags: str
    unknown_sub_tlvs: NotRequired[dict[SubTlvType, int]]


class Topology(TypedDict, total=False):
    """Multi-topology information within one LSP."""

    att: int
    ol: int
    extended_is: dict[SystemId, int]
    ipv6_prefixes: dict[Prefix, Reachability]


class Lsp(TypedDict):
    """Link state PDU and its advertised reachability."""

    sequence_number: str
    checksum: str
    lifetime: NotRequired[int]
    a_p_o_t: str
    marker: NotRequired[str]
    instance: NotRequired[str]
    area_address: NotRequired[str]
    nlpids: NotRequired[list[str]]
    hostname: NotRequired[str]
    hostname_length: NotRequired[int]
    router_id: NotRequired[str]
    ip_address: NotRequired[str]
    ipv6_address: NotRequired[str]
    topologies: NotRequired[dict[TopologyId, Topology]]
    extended_is: NotRequired[dict[SystemId, int]]
    extended_ip: NotRequired[dict[Prefix, Reachability]]
    digest_offset: NotRequired[int]


class Database(TypedDict):
    """IS-IS database by level and LSP ID."""

    levels: dict[Level, dict[LspId, Lsp]]


class IsisProcess(TypedDict):
    """Link state databases by VRF."""

    vrfs: dict[VrfName, Database]


class ShowIsisDatabaseDetailResult(TypedDict):
    """Link state databases by process."""

    processes: dict[IsisInstance, IsisProcess]


_LSP = (
    r"(\S+\.[\da-fA-F]{2}-[\da-fA-F]{2}) *(\*)? *(0x\w+) (0x\w+) "
    rf"({NUMBER}) (\d+/\d+/\d+/\d+)"
)
_DETAILS = (
    r"Instance : (?P<instance>\S+)",
    r"Area Address : (?P<area_address>\S+)",
    rf"Hostname : (?P<hostname>\S+) Length : (?P<hostname_length>{NUMBER})",
    r"Router ID : (?P<router_id>\S+)",
    r"IP Address : (?P<ip_address>\S+)",
    r"IPv6 Address : (?P<ipv6_address>\S+)",
    rf"Digest Offset : (?P<digest_offset>{NUMBER})",
)


def _attributes(lsp: Lsp, line: str) -> bool:
    if m := re.fullmatch(r"NLPID : (0x\w+(?: 0x\w+)*)", line):
        check_new(lsp, "nlpids", line)
        lsp["nlpids"] = m[1].split()
    elif m := re.fullmatch(r"(?:MT TopoId : )?TopoId:(\d+) Att: (\d+) Ol: (\d+)", line):
        topology = lsp.setdefault("topologies", {}).setdefault(m[1], {})
        if "att" in topology:
            raise ValueError(f"Duplicate topology: {line}")
        topology.update(att=int(m[2]), ol=int(m[3]))
    elif m := re.fullmatch(r"Extended IS : (\S+) Metric : (\d+)", line):
        insert(lsp.setdefault("extended_is", {}), m[1], int(m[2]))
    else:
        return fields(line, _DETAILS, lsp, {"hostname_length", "digest_offset"})
    return True


def _prefix(table: dict[str, Reachability], match: re.Match[str]) -> Reachability:
    entry = Reachability(metric=int(match[2]), flags=match[3])
    return insert(table, match[1], entry)


def _reachability(lsp: Lsp, rows: list[str]) -> None:
    """Keep continuation rows with the selected topology and most recent prefix."""
    topology = None
    prefix = None
    for line in rows:
        if m := re.fullmatch(r"Unknown Sub-TLV : Length : (\d+) Type : (\d+)", line):
            if prefix is None:
                raise ValueError(f"Orphan sub-TLV: {line}")
            insert(prefix.setdefault("unknown_sub_tlvs", {}), m[2], int(m[1]))
            continue
        prefix = None
        if m := re.fullmatch(r"(?:MT-IPv6 Prefx : TopoId :|TopoId:) (\d+)", line):
            topology = lsp.setdefault("topologies", {}).setdefault(m[1], {})
        elif m := re.fullmatch(
            rf"Extended IP : ({IPV4_PREFIX}) Metric : (\d+) \((\S+)\)", line
        ):
            prefix = _prefix(lsp.setdefault("extended_ip", {}), m)
        elif topology is not None and (
            m := re.fullmatch(r"([a-fA-F0-9:]+/\d+) Metric : (\d+) \((\S+)\)", line)
        ):
            prefix = _prefix(topology.setdefault("ipv6_prefixes", {}), m)
        elif topology is not None and (
            m := re.fullmatch(r"(?:MtExtend IS : )?(\S+) Metric : (\d+)", line)
        ):
            insert(topology.setdefault("extended_is", {}), m[1], int(m[2]))
        elif not _attributes(lsp, line):
            raise ValueError(f"Invalid LSP detail: {line}")


def _database(rows: list[str]) -> Database:
    database = Database(levels={})
    for header, body in blocks(rows, r"IS-IS Level-(\d+) Link State Database"):
        table: dict[str, Lsp] = {}
        insert(database["levels"], header[1], table)
        entries = (
            line
            for line in body
            if line != "LSPID Seq Number Checksum Lifetime A/P/O/T"
        )
        for m, details in blocks(wrapped(entries, _LSP), _LSP):
            lsp = Lsp(sequence_number=m[3], checksum=m[4], a_p_o_t=m[6])
            if present(m[5]):
                lsp["lifetime"] = int(m[5])
            if m[2]:
                lsp["marker"] = m[2]
            _reachability(lsp, details)
            insert(table, m[1], lsp)
    return database


@register(
    OS.CISCO_NXOS,
    r"show isis database detail(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show isis database detail [vrf <vrf>]",
)
class ShowIsisDatabaseDetailParser(
    BaseParser[ShowIsisDatabaseDetailResult, "ShowIsisDatabaseDetailResultWithNulls"]
):
    """Parse show isis database detail on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIsisDatabaseDetailResult:
        """Parse the CLI output."""
        processes: dict[str, IsisProcess] = {}
        for process, vrf, rows in process_tables(output, "LSP database "):
            vrfs = processes.setdefault(process, {"vrfs": {}})["vrfs"]
            insert(vrfs, vrf, _database(rows))
        return {"processes": processes}
