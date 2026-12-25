"""Parse 'show isis node' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._isis import (
    FLEX,
    NUMBER,
    SID_FLAGS,
    TAG,
    Algorithm,
    Level,
    Sid,
    SystemId,
    check_key,
    fields,
    interface,
    lines,
    number,
    read_fields,
    sections,
    sid,
)
from muninn.registry import register
from muninn.schema import InterfaceName, IsisInstance, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_isis_node import ShowIsisNodeResultWithNulls


BlockIndex = Annotated[str, SchemaDoc("Segment routing block index.")]
AdjacencySid = Annotated[str, SchemaDoc("Adjacency SID value.")]


class NodeAddress(TypedDict, total=False):
    """Node address and advertising LSP."""

    address: str
    lsp: int


class NodeBlock(TypedDict):
    """Segment routing label block."""

    start: int
    range: int
    lsp: int


class NodePolicy(TypedDict, total=False):
    """Policy for the SR endpoint."""

    ifnum: int
    metric: int
    flag: int


AffinityType = Annotated[str, SchemaDoc("Affinity constraint such as Include-any.")]


class FlexDefinition(TypedDict):
    """Flex algorithm parameters."""

    metric_type: str
    algorithm_type: str
    priority: int
    affinity: NotRequired[dict[AffinityType, str]]


class IsisNode(TypedDict, total=False):
    """Node addressing, label information, and capabilities."""

    ip_router_id: NodeAddress
    ip_interface_address: NodeAddress
    ip_pq_address: str
    ip_prefix_sid: Sid
    ip_strict_spf_sid: Sid
    adjacency_sids: dict[
        SystemId,
        dict[AdjacencySid, Annotated[int, SchemaDoc("Advertising LSP number.")]],
    ]
    lsp_index: int
    srgb: dict[BlockIndex, NodeBlock]
    srlb: dict[BlockIndex, NodeBlock]
    sr_capable: str
    strict_spf_capable: str
    capabilities_lsp: int
    sr_endpoint: str
    policies: dict[InterfaceName, NodePolicy]
    sr_flex_algorithms: list[int]
    flex_algorithms: dict[Algorithm, FlexDefinition]


class ShowIsisNodeResult(TypedDict):
    """IS-IS nodes by tag, level, and system ID."""

    tags: dict[IsisInstance, dict[Level, dict[SystemId, IsisNode]]]


_NODE = re.compile(r"ISIS (level-\d+) node information for (\S+)")
_ADDRESS = re.compile(rf"IP (router ID|interface address): (\S+) \(LSP #({NUMBER})\)")
_SID = re.compile(rf"IP (prefix|strict-SPF) SID: (\d+), {SID_FLAGS}")
_BLOCK = re.compile(
    r"(SRGB|SRLB) start\[(\d+)\]: (\d+), \1 range\[\2\]: (\d+) \(LSP #(\d+)\)"
)
_SETTINGS = (
    (r"IP PQ address: (\S+)", "ip_pq_address"),
    (r"LSP index: (\d+)", "lsp_index"),
    (
        r"SR capable: (\S+), Strict-SPF capable: (\S+)(?: \(LSP #(\d+)\))?",
        "sr_capable strict_spf_capable capabilities_lsp",
    ),
    (r"SR end-point: (\S+)", "sr_endpoint"),
)


def _detail(node: IsisNode, row: str) -> None:
    if match := _ADDRESS.fullmatch(row):
        key = "ip_router_id" if match[1] == "router ID" else "ip_interface_address"
        address = NodeAddress()
        fields(address, row, address=match[2], lsp=number(match[3]))
        fields(node, row, **{key: address})
    elif match := _SID.fullmatch(row):
        key = "ip_prefix_sid" if match[1] == "prefix" else "ip_strict_spf_sid"
        fields(node, row, **{key: sid(*match.groups()[1:])})
    elif match := _BLOCK.fullmatch(row):
        blocks = (
            node.setdefault("srgb", {})
            if match[1] == "SRGB"
            else node.setdefault("srlb", {})
        )
        check_key(blocks, match[2], row)
        blocks[match[2]] = NodeBlock(
            start=int(match[3]), range=int(match[4]), lsp=int(match[5])
        )
    elif match := re.fullmatch(
        rf"Policy: (\S+) ifnum ({NUMBER}) metric ({NUMBER}) flag ({NUMBER})", row
    ):
        policies = node.setdefault("policies", {})
        name = interface(match[1])
        check_key(policies, name, row)
        policies[name] = NodePolicy()
        fields(
            policies[name],
            row,
            ifnum=number(match[2]),
            metric=number(match[3]),
            flag=number(match[4]),
        )
    elif match := re.fullmatch(r"SR Flex Algorithm (\d+(?:,\d+)*)", row):
        fields(node, row, sr_flex_algorithms=[int(n) for n in match[1].split(",")])
    elif match := FLEX.fullmatch(row):
        algos = node.setdefault("flex_algorithms", {})
        check_key(algos, match[1], row)
        algos[match[1]] = FlexDefinition(
            metric_type=match[2], algorithm_type=match[3], priority=int(match[4])
        )
    elif not read_fields(
        node, row, _SETTINGS, strings=("sr_capable", "strict_spf_capable")
    ):
        raise ValueError(f"Invalid IS-IS node detail: {row}")


def _node(system: str, rows: list[str]) -> IsisNode:
    node = IsisNode()
    adj = None
    pending = iter(rows)
    for row in pending:
        if match := re.fullmatch(r"Affinity (\S+):", row):
            value = next(pending, "")
            if not node.get("flex_algorithms") or not re.fullmatch(
                r"0x[\da-fA-F]+", value
            ):
                raise ValueError(f"Invalid affinity: {row} {value}")
            definition = next(reversed(node["flex_algorithms"].values()))
            fields(definition.setdefault("affinity", {}), row, **{match[1]: value})
        elif match := re.fullmatch(r"Adj-sid from (\S+) to (\S+)", row):
            if match[1] != system:
                raise ValueError(f"Inconsistent adjacency source: {row}")
            adj = node.setdefault("adjacency_sids", {}).setdefault(match[2], {})
        elif adj is not None and (
            match := re.fullmatch(r"adj-sid (\d+)\s+\(LSP #(\d+)\)", row)
        ):
            check_key(adj, match[1], row)
            adj[match[1]] = int(match[2])
        else:
            adj = None
            _detail(node, row)
    return node


@register(
    OS.CISCO_IOSXE,
    r"show isis node (?P<level>level-[12])",
    doc_template="show isis node <level>",
)
@register(OS.CISCO_IOSXE, "show isis node")
class ShowIsisNodeParser(BaseParser[ShowIsisNodeResult, "ShowIsisNodeResultWithNulls"]):
    """Parser for 'show isis node'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIsisNodeResult:
        """Parse show isis node output."""
        tags: dict[str, dict[str, dict[str, IsisNode]]] = {}
        for tag, block in sections(lines(output), TAG):
            levels = tags.setdefault(tag[1], {})
            for header, rows in sections(block, _NODE):
                nodes = levels.setdefault(header[1], {})
                check_key(nodes, header[2], header[0])
                nodes[header[2]] = _node(header[2], rows)
        return {"tags": tags}
