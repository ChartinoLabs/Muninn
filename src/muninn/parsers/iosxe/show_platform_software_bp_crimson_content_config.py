"""Parse IOS-XE configured SVL links and ports."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._evpn import cells
from ._fields import add, cli_lines
from ._security import NUMBER, PLACEHOLDER, Lines
from .show_platform_software_tdl_database_content_bp_config import (
    Node,
    NodeId,
    domain_row,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_bp_crimson_content_config import (
        ShowBpCrimsonContentConfigResultWithNulls,
    )

LinkId = Annotated[str, SchemaDoc("SVL link ID.")]


class Port(TypedDict, total=False):
    """Physical port location and SVL link."""

    link: str
    slot: str
    bay: str
    port: str


class Config(Node):
    """Node priority, key, domain, and configured SVL links and ports."""

    fips_key: NotRequired[str]
    svl_links: NotRequired[dict[LinkId, str]]
    svl_ports: NotRequired[dict[InterfaceName, Port]]


class ShowBpCrimsonContentConfigResult(TypedDict):
    """Configured nodes."""

    nodes: dict[NodeId, Config]


def port_row(lines: Lines, heading: str, pattern: str) -> re.Match[str]:
    """Keep empty port columns in place and join wrapped interface names."""
    starts = [m.start() for m in re.finditer(r"\S+", heading)]
    end = starts[1]
    line = lines.rows.popleft()
    if INTERFACE_NAME_RE.fullmatch(line) and lines.rows:
        line = (line + " ").ljust(end) + lines.rows.popleft()
    row = re.fullmatch(pattern, line)
    if (
        not row
        and line[end : end + 1].isdigit()
        and INTERFACE_NAME_RE.fullmatch(line[:end])
    ):
        line = line[:end] + " " + line[end:]
        row = re.fullmatch(pattern, line)
    if not row:
        values = cells(line, starts)
        row = re.fullmatch(pattern, " ".join(v or "-" for v in values))
    if not row or not INTERFACE_NAME_RE.fullmatch(row[1]) or len(line.split()) < 2:
        raise ValueError(f"Invalid port row: {line}")
    return row


def _ports(lines: Lines) -> dict[str, Port]:
    heading = lines.expect(r"Interface\s+Link\s+Slot:Bay:Port")
    ports: dict[str, Port] = {}
    while lines.rows and not re.fullmatch(r"Node\s+Priority", lines.next_line):
        row = port_row(
            lines,
            heading[0],
            rf"(\S+)\s+{NUMBER}\s+(?:(\d+):(\d+):(\d+)|{PLACEHOLDER})",
        )
        name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
        entry = Port()
        if row[2]:
            entry["link"] = row[2]
        if row[3]:
            entry.update(slot=row[3], bay=row[4], port=row[5])
        add(ports, name, entry, row[0])
    return ports


@register(OS.CISCO_IOSXE, "show platform software bp crimson content config")
class ShowBpCrimsonContentConfigParser(
    BaseParser[
        ShowBpCrimsonContentConfigResult, "ShowBpCrimsonContentConfigResultWithNulls"
    ]
):
    """Parse configured SVL links and ports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowBpCrimsonContentConfigResult:
        """Read configured SVL links and ports."""
        lines = Lines.from_rows(cli_lines(output))
        result = ShowBpCrimsonContentConfigResult(nodes={})
        while lines.rows:
            lines.expect(r"Node\s+Priority")
            priority = lines.expect(rf"(\d+)\s+{NUMBER}")
            node: Config = Config()
            if priority[2]:
                node["priority"] = int(priority[2])
            if lines.take("FIPSKEY") and (value := lines.value(r"(\S+)")):
                node["fips_key"] = value
            lines.expect(r"Node\s+Domain\s+Mode\s+Router-ID")
            identifier, domain = domain_row(lines)
            if identifier != priority[1]:
                raise ValueError(
                    f"Conflicting BP nodes: {priority[0]} and {identifier}"
                )
            node = {**node, **domain}
            if lines.take("Configured SVL Links:"):
                node["svl_links"] = {}
                while link := lines.take(r"Link ID:\s*(\d+)\s+\((.+)\)"):
                    add(node["svl_links"], link[1], link[2], link[0])
            if lines.take("Configured SVL Ports:"):
                node["svl_ports"] = _ports(lines)
            add(result["nodes"], identifier, node, priority[0])
        if not result["nodes"]:
            raise ValueError("Missing BP nodes")
        return result
