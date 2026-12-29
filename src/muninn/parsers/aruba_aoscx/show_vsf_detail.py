"""Parse Aruba AOS-CX 'show vsf detail' output."""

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
from muninn.parsers.aruba_aoscx._aoscx_fields import (
    blocks,
    field_rows,
    fields,
    insert,
    lines,
    quantity,
    split_at,
)
from muninn.registry import register
from muninn.schema import SchemaDoc, SwitchNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_aoscx.show_vsf_detail import ShowVsfDetailResultWithNulls


LinkId = Annotated[str, SchemaDoc("VSF link number on the member.")]


class Link(TypedDict):
    """VSF link state and peer connection."""

    state: NotRequired[str]
    peer_member: NotRequired[str]
    peer_link: NotRequired[str]


class Member(TypedDict, total=False):
    """Identity, role, utilization, and VSF links."""

    mac_address: str
    type: str
    model: str
    status: str
    rom_version: str
    serial_number: str
    uptime: str
    cpu_utilization_percent: int
    memory_utilization_percent: int
    links: dict[LinkId, Link]


class ShowVsfDetailResult(TypedDict, total=False):
    """VSF stack details and members."""

    mac_address: str
    secondary: str
    topology: str
    status: str
    split_detection_method: str
    software_version: str
    force_autojoin: str
    autojoin_eligibility_status: str
    autojoin_ineligibility_reason: str
    name: str
    contact: str
    location: str
    members: Required[dict[SwitchNumber, Member]]


_STACK = {
    "MAC Address": "mac_address",
    "Secondary": "secondary",
    "Topology": "topology",
    "Status": "status",
    "Split Detection Method": "split_detection_method",
    "Software Version": "software_version",
    "Force Autojoin": "force_autojoin",
    "Autojoin Eligibility Status": "autojoin_eligibility_status",
    "Autojoin Ineligibility Reason": "autojoin_ineligibility_reason",
    "Name": "name",
    "Contact": "contact",
    "Location": "location",
}
_MEMBER = {
    "MAC Address": "mac_address",
    "Type": "type",
    "Model": "model",
    "Status": "status",
    "ROM Version": "rom_version",
    "Serial Number": "serial_number",
    "Uptime": "uptime",
    "CPU Utilization": "cpu_utilization_percent",
    "Memory Utilization": "memory_utilization_percent",
}
_ID = re.compile(r"Member ID\s*:\s*(\d+)")
_LINK = re.compile(r"VSF Link (\d+)(?:\s*:\s*(.*))?")
_CONNECTION = re.compile(r"([^,]+)(?:, connected to peer member (\S+), link (\S+))?")


def _links(rows: list[str]) -> dict[str, Link]:
    links: dict[str, Link] = {}
    seen: set[str] = set()
    for row in rows:
        match = _LINK.fullmatch(row)
        if not match or match[1] in seen:
            raise ValueError(f"Invalid or duplicate VSF link: {row}")
        seen.add(match[1])
        if not populated(match[2]):
            continue
        peer = _CONNECTION.fullmatch(match[2])
        if not peer:
            raise ValueError(f"Invalid VSF link: {row}")
        link = Link()
        if populated(peer[1]):
            link["state"] = peer[1]
        if populated(peer[2]):
            if not peer[2].isdecimal():
                raise ValueError(f"Invalid VSF peer member: {row}")
            link["peer_member"] = peer[2]
        if populated(peer[3]):
            if not peer[3].isdecimal():
                raise ValueError(f"Invalid VSF peer link: {row}")
            link["peer_link"] = peer[3]
        links[match[1]] = link
    return links


def _member(rows: list[str]) -> Member:
    details, link_rows = split_at(rows, _LINK)
    data: dict[str, object] = {}
    for key, value, row in field_rows(details, _MEMBER):
        if key.endswith("_percent"):
            percent = quantity(value, "%", row)
            if percent is not None:
                data[key] = percent
        else:
            data[key] = value
    if links := _links(link_rows):
        data["links"] = links
    if not data:
        raise ValueError(f"Empty VSF member: {rows}")
    return cast(Member, data)


@register(OS.ARUBA_AOSCX, "show vsf detail")
class ShowVsfDetailParser(
    BaseParser[ShowVsfDetailResult, "ShowVsfDetailResultWithNulls"]
):
    """Parse 'show vsf detail'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.REDUNDANCY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVsfDetailResult:
        """Read the VSF stack summary, members, and peer links."""
        rows = lines(output, cls.command)
        if rows[0] != "VSF Stack":
            raise ValueError(f"Expected VSF Stack: {rows[0]}")
        stack, members = split_at(rows[1:], _ID)
        result = cast(ShowVsfDetailResult, fields(stack, _STACK))
        result["members"] = {}
        for match, group in blocks(members, _ID):
            insert(result["members"], match[1], _member(group), match[0])
        return result
