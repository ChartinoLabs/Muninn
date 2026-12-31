"""Parse HP ProCurve 'show vsf detail' output."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NotRequired,
    Required,
    TypedDict,
    cast,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_procurve._procurve_fields import (
    blocks,
    fields,
    insert,
    lines,
    number,
    split_at,
)
from muninn.registry import register
from muninn.schema import SchemaDoc, SwitchNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_procurve.show_vsf_detail import ShowVsfDetailResultWithNulls


LinkId = Annotated[str, SchemaDoc("VSF link number on the member.")]


class Link(TypedDict):
    """VSF link state and peer."""

    state: str
    peer_member: NotRequired[str]


class Member(TypedDict, total=False):
    """VSF member identity, role, resource usage, and links."""

    mac_address: str
    type: str
    model: str
    priority: int
    status: str
    rom_version: str
    serial_number: str
    uptime: str
    cpu_utilization_percent: int
    memory_total_bytes: int
    memory_free_bytes: int
    links: dict[LinkId, Link]


class ShowVsfDetailResult(TypedDict, total=False):
    """VSF domain settings and members."""

    domain_id: Required[str]
    mac_address: str
    topology: str
    status: str
    uptime: str
    mad: str
    port_speed: str
    software_version: str
    name: str
    contact: str
    location: str
    members: Required[dict[SwitchNumber, Member]]


_STACK = {
    "VSF Domain ID": "domain_id",
    "MAC Address": "mac_address",
    "VSF Topology": "topology",
    "VSF Status": "status",
    "Uptime": "uptime",
    "VSF MAD": "mad",
    "VSF Port Speed": "port_speed",
    "Software Version": "software_version",
    "Name": "name",
    "Contact": "contact",
    "Location": "location",
}
_MEMBER = {
    "MAC Address": "mac_address",
    "Type": "type",
    "Model": "model",
    "Priority": "priority",
    "Status": "status",
    "ROM Version": "rom_version",
    "Serial Number": "serial_number",
    "Uptime": "uptime",
    "CPU Utilization": "cpu_utilization_percent",
    "Memory - Total": "memory_total_bytes",
    "Free": "memory_free_bytes",
}
_HEADING = r"Member ID\s*:\s*(\d+)"
_LINK = re.compile(r"#(\d+)\s*:\s*([^,]+?)(?:,\s*Peer member\s+(\d+))?")


def _links(rows: list[str]) -> dict[str, Link]:
    links: dict[str, Link] = {}
    for row in rows:
        match = _LINK.fullmatch(row.strip())
        if not match or not populated(match[2]):
            raise ValueError(f"Invalid VSF link: {row}")
        link = Link(state=match[2])
        if match[3]:
            link["peer_member"] = match[3]
        insert(links, match[1], link, row)
    return links


def _member(rows: list[str]) -> Member:
    details, links = split_at(rows, "VSF Links -")
    values = fields(details, _MEMBER, numbers=("priority",))
    for key, unit in (
        ("cpu_utilization_percent", "%"),
        ("memory_total_bytes", " bytes"),
        ("memory_free_bytes", " bytes"),
    ):
        if key in values:
            value = str(values[key])
            if not value.endswith(unit):
                raise ValueError(f"Invalid units for {key}: {rows}")
            count = value.removesuffix(unit).strip()
            if populated(count):
                values[key] = number(count, str(rows))
            else:
                del values[key]
    if links:
        values["links"] = _links(links[1:])
    if not values:
        raise ValueError(f"Missing member details: {rows}")
    return cast(Member, values)


@register(OS.HP_PROCURVE, "show vsf detail")
class ShowVsfDetailParser(
    BaseParser[ShowVsfDetailResult, "ShowVsfDetailResultWithNulls"]
):
    """Parse 'show vsf detail'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.REDUNDANCY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVsfDetailResult:
        """Read the output of 'show vsf detail'."""
        stack, members = split_at(lines(output, cls.command), _HEADING)
        data = fields(stack, _STACK)
        if "domain_id" not in data or not members:
            raise ValueError(f"Missing VSF domain or members: {stack}")
        result = cast(ShowVsfDetailResult, data)
        result["members"] = {}
        for key, body in blocks(members, _HEADING):
            insert(result["members"], key, _member(body), f"Member ID: {key}")
        return result
