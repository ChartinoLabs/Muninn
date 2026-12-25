"""Read the common IOS-XR OSPFv3 topology hierarchy."""

from collections.abc import Callable, Iterator
from typing import Annotated, TypedDict, TypeVar

from muninn.patterns import IPV4_ADDRESS
from muninn.schema import SchemaDoc

from ._cli_lines import check_new
from ._igp_lines import Lines

InstanceName = Annotated[str, SchemaDoc("OSPFv3 instance name.")]
RouterId = Annotated[str, SchemaDoc("Topology node's router ID.")]
InterfaceId = Annotated[str, SchemaDoc("OSPFv3 interface ID.")]


class NodeHeader(TypedDict, total=False):
    """Optional attributes of an OSPFv3 topology node."""

    root: bool
    roles: list[str]


def instances(lines: Lines) -> Iterator[tuple[str, str, str]]:
    """Yield each instance with its process and local router ID."""
    while lines.line:
        process = lines.require(r"Process\s+(\S+)")[1]
        while True:
            instance = lines.require(r"Instance\s*:\s*(\S+)")[1]
            router_id = lines.require(rf"Router ID\s*:\s*({IPV4_ADDRESS})")[1]
            yield process, instance, router_id
            if not lines.line.startswith("Instance"):
                break


T = TypeVar("T")


def read_nodes(
    lines: Lines,
    count_pattern: str,
    read_node: Callable[[Lines, NodeHeader, str | None], T],
) -> tuple[dict[str, T], dict[str, dict[str, T]]]:
    """Separate router nodes from pseudonodes identified by interface ID."""
    routers: dict[str, T] = {}
    pseudo: dict[str, dict[str, T]] = {}
    while lines.line.startswith("Node"):
        m = lines.require(
            rf"Node\s*:\s*({IPV4_ADDRESS})(?: interface-id (\d+) \(pseudo\))?"
            rf"( \(root\))?{count_pattern}"
            r"(?:\s+([\w-]+(?:,\s*[\w-]+)*))?"
        )
        table = pseudo.setdefault(m[1], {}) if m[2] else routers
        key = m[2] or m[1]
        check_new(table, key, m[0])
        header = NodeHeader()
        if m[3]:
            header["root"] = True
        if m[5]:
            header["roles"] = [role.strip() for role in m[5].split(",")]
        table[key] = read_node(lines, header, m[4])
    return routers, pseudo
