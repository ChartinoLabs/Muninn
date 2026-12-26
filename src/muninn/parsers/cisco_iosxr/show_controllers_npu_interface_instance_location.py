"""IOS-XR NPU queue allocation by node and interface."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import (
    InterfaceName,
    NodeLocation,
    SchemaDoc,
)
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import check_new, interface_cells, placeholder, wrapped_row
from ._igp_lines import NUMBER, Lines, numbers

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_controllers_npu_interface_instance_location import (  # noqa: E501
        ResultWithNulls,
    )


class Queue(TypedDict, total=False):
    """Interface handle, NPU identifiers, and VOQ values."""

    handle_hex: str
    pp_port: int
    system_port: int
    voq_base: int
    flow_base: int
    voq_port_type: str
    port_speed: str


Npu = Annotated[str, SchemaDoc("NPU number.")]
Core = Annotated[str, SchemaDoc("NPU core number.")]


class Result(TypedDict):
    """Queue assignments and locations with no available data."""

    nodes: dict[NodeLocation, dict[InterfaceName, dict[Npu, dict[Core, Queue]]]]
    unsupported_or_no_data: NotRequired[list[str]]


def _header(lines: Lines) -> str:
    lines.require("-+")
    location = lines.require(r"Node ID:\s+(\S+)")[1]
    lines.require(r"Intf\s+Intf\s+NPU NPU\s+PP\s+Sys\s+VOQ\s+Flow\s+VOQ\s+Port")
    lines.require(r"name\s+handle\s+#\s+core Port Port\s+base\s+base\s+port\s+speed")
    lines.require(r"\(hex\)\s+type")
    lines.require("-+")
    return location


def _row(lines: Lines) -> re.Match[str]:
    row = wrapped_row(lines, INTERFACE_NAME, 13)
    pattern = (
        rf"(\S+)\s+(\S+)\s+(\d+)\s+(\d+)\s+{NUMBER}\s+{NUMBER}"
        rf"\s+{NUMBER}\s+{NUMBER}\s+(\S+)\s+(\S+)"
    )
    if match := re.fullmatch(pattern, row):
        return match
    # VOQ port type begins one space before its heading.
    for cells in interface_cells(row, 13, 22, 26, 31, 36, 42, 48, 54, 62):
        if not re.fullmatch(INTERFACE_NAME, cells[0]):
            continue
        if match := re.fullmatch(pattern, " ".join(cell or "-" for cell in cells)):
            return match
    raise ValueError(row)


def _queue(row: re.Match[str]) -> Queue:
    entry = cast(
        Queue,
        numbers(pp_port=row[5], system_port=row[6], voq_base=row[7], flow_base=row[8]),
    )
    if not placeholder(row[2]):
        entry["handle_hex"] = row[2]
    if not placeholder(row[9]):
        entry["voq_port_type"] = row[9]
    if not placeholder(row[10]):
        entry["port_speed"] = row[10]
    return entry


@register(
    OS.CISCO_IOSXR,
    (
        r"show controllers npu voq-usage "
        rf"interface (?P<interface>{INTERFACE_ARGUMENT}) "
        r"instance (?P<instance>[^\s|]+) location (?P<location>[^\s|]+)"
    ),
    doc_template=(
        "show controllers npu voq-usage interface <interface> "
        "instance <instance> location <location>"
    ),
)
class ShowControllersNpuInterfaceInstanceLocationParser(
    BaseParser[Result, "ResultWithNulls"]
):
    """Read NPU queue allocation by node and interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the CLI output."""
        lines = Lines(output)
        result = Result(nodes={})
        while lines.line:
            if msg := lines.take(
                r"Not supported on this location (\S+) or Data not found"
            ):
                result.setdefault("unsupported_or_no_data", []).append(msg[1])
                continue
            node = _header(lines)
            interfaces = result["nodes"].setdefault(node, {})
            while lines.line and not lines.line.startswith(("-", "Not supported ")):
                m = _row(lines)
                name = canonical_interface_name(m[1], os=OS.CISCO_IOSXR)
                cores = interfaces.setdefault(name, {}).setdefault(m[3], {})
                check_new(cores, m[4], m[0])
                cores[m[4]] = _queue(m)
            if not interfaces:
                raise ValueError(lines.line or "Missing NPU rows")
        if not result["nodes"]:
            raise ValueError("Missing NPU nodes")
        return result
