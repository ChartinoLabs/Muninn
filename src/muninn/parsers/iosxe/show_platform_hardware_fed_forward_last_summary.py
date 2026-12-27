"""Parse IOS-XE FED last packet forwarding summaries."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NotRequired,
    TypedDict,
    cast,
    get_type_hints,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fed_asic import MODE, SWITCH
from muninn.parsers.iosxe._fed_ifm import interface_name, scalar
from muninn.parsers.iosxe._fields import (
    add,
    blocks,
    cli_lines,
    is_placeholder,
    named_blocks,
)
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_forward_last_summary import (
        ShowFedForwardLastSummaryResultWithNulls,
    )


Layer = Annotated[str, SchemaDoc("Packet layer name.")]
Field = Annotated[str, SchemaDoc("Packet field name.")]


class Code(TypedDict, total=False):
    """Printed index or type with its optional symbolic name."""

    value: int
    name: str


class Lookup(TypedDict, total=False):
    """Adjacency or final forwarding decision."""

    station_index: Code
    destination_index: Code
    rewrite_index: Code
    dest_mod_index: Code
    cpu_map_index: Code
    forwarding_mode: Code
    replication_bit_map: str
    replication_targets: list[str]
    winner: str
    qos_label: int
    sgt: int
    dgtid: str


class Ingress(TypedDict, total=False):
    """Ingress port, routing state, and lookup results."""

    port: str
    global_port_number: int
    local_port_number: int
    asic_port_number: int
    asic_instance: int
    vlan: int
    mapped_vlan_id: int
    stp_instance: int
    block_forward: int | str
    block_learn: int | str
    l3_interface: int
    ipv4_routing: str
    ipv6_routing: str
    vrf_id: str
    adjacency: Lookup
    decision: Lookup


class OutputPort(TypedDict, total=False):
    """One output rewrite for a port."""

    asic_instance: int
    cpu_queue: Code
    unique_ri: int
    rewrite_type: Code
    mapped_rewrite_type: Code
    vlan: int
    mapped_vlan_id: int


class Egress(TypedDict, total=False):
    """Possible replication ports and their output rewrites."""

    possible_replication: list[str]
    output_port_data: dict[InterfaceName, list[OutputPort]]


class ShowFedForwardLastSummaryResult(TypedDict):
    """Decoded packet and forwarding stages."""

    input_packet_details: dict[Layer, dict[Field, str | int]]
    ingress: Ingress
    egress: NotRequired[Egress]


def _packet(lines: list[str]) -> dict[str, dict[str, str | int]]:
    packet: dict[str, dict[str, str | int]] = {}
    for layer, body in named_blocks(lines, re.compile(r"###\[ (.+) \]###")).items():
        fields: dict[str, str | int] = {}
        for line in body:
            if not (row := re.fullmatch(r"(\w+)\s*=\s*(.*)", line)):
                raise ValueError(f"Invalid packet field: {line}")
            value = row[2].strip("'")
            add(
                fields,
                row[1],
                int(value)
                if value.isdecimal() and not row[2].startswith("'")
                else value,
                line,
            )
        fields = {k: v for k, v in fields.items() if not is_placeholder(str(v))}
        if not fields:
            raise ValueError(f"Missing packet fields for {layer}")
        packet[layer] = fields
    return packet


def _code(value: str, line: str) -> Code:
    if not (match := re.fullmatch(rf"({NUMBER})(?:\s+\[(.+)\])?", value)):
        raise ValueError(f"Invalid forwarding index: {line}")
    code = Code()
    if match[1].isdecimal():
        code["value"] = int(match[1])
    if match[2] and not is_placeholder(match[2]):
        code["name"] = match[2]
    return code


def _replication(value: str, line: str) -> dict[str, object]:
    match = re.fullmatch(r"(0x[\da-fA-F]+\s+)?\['([^']+(?:',\s*'[^']+)*)'\]", value)
    if not match:
        raise ValueError(f"Invalid replication: {line}")
    result: dict[str, object] = {"replication_targets": re.split(r"',\s*'", match[2])}
    if match[1]:
        result["replication_bit_map"] = match[1].strip()
    return result


def _fields(schema: type, body: list[str]) -> dict:
    fields: dict = {}
    kinds = get_type_hints(schema)
    seen: set[str] = set()
    for line in body:
        label, sep, value = line.partition(":")
        key = (
            "_".join(label.lower().split())
            .replace("blockforward", "block_forward")
            .replace("blocklearn", "block_learn")
        )
        value = value.strip()
        if not sep or key not in kinds or key in seen:
            raise ValueError(f"Invalid forwarding field: {line}")
        seen.add(key)
        if is_placeholder(value):
            continue
        if key == "replication_bit_map":
            for name, item in _replication(value, line).items():
                add(fields, name, item, line)
        elif kinds[key] is Code:
            add(fields, key, _code(value, line), line)
        elif key == "port":
            add(fields, key, interface_name(value), line)
        else:
            add(fields, key, scalar(schema, key, value, line), line)
    return fields


def _ingress(body: list[str]) -> Ingress:
    sections = named_blocks(
        ["Ingress:", *body], re.compile(r"(Ingress|Adjacency|Decision):")
    )
    result = _fields(Ingress, sections.pop("Ingress"))
    for key, items in sections.items():
        add(result, key.lower(), _fields(Lookup, items), key)
    return cast(Ingress, result)


def _egress(body: list[str]) -> Egress:
    sections = named_blocks(
        body, re.compile(r"(Possible Replication|Output Port Data)\s*:")
    )
    result = Egress()
    if "Possible Replication" in sections:
        lines = Lines.from_rows(sections["Possible Replication"])
        result["possible_replication"] = []
        while lines.rows:
            result["possible_replication"].append(
                interface_name(lines.expect(r"Port\s*:\s*(\S+)")[1])
            )
    if "Output Port Data" in sections:
        ports: dict[str, list[OutputPort]] = {}
        for row, fields in blocks(sections["Output Port Data"], r"Port\s*:\s*(\S+)"):
            data = cast(OutputPort, _fields(OutputPort, fields))
            ports.setdefault(interface_name(row[1]), []).append(data)
        result["output_port_data"] = ports
    return result


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"forward last summary",
    doc_template="show platform hardware fed switch <switch> forward last summary",
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"forward last summary",
    doc_template="show platform hardware fed <mode> forward last summary",
)
class ShowFedForwardLastSummaryParser(
    BaseParser[
        ShowFedForwardLastSummaryResult, "ShowFedForwardLastSummaryResultWithNulls"
    ]
):
    """Parse FED last packet forwarding summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowFedForwardLastSummaryResult:
        """Read last packet forwarding summaries."""
        sections = named_blocks(
            cli_lines(output), re.compile(r"(Input Packet Details|Ingress|Egress):")
        )
        if not sections.get("Input Packet Details") or not sections.get("Ingress"):
            raise ValueError("Missing packet or ingress details")
        result = ShowFedForwardLastSummaryResult(
            input_packet_details=_packet(sections["Input Packet Details"]),
            ingress=_ingress(sections["Ingress"]),
        )
        if "Egress" in sections:
            result["egress"] = _egress(sections["Egress"])
        return result
