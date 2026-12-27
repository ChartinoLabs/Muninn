"""Parse IOS-XE FED NAT access lists."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fed_access import AsicId, VrfId, fed_lines, table_rows
from ._fed_route_nat import nat_rows
from ._fields import CELL, add
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_nat_acl import (
        ShowFedNatAclResultWithNulls,
    )


class Ace(TypedDict, total=False):
    """Unnumbered NAT match, in evaluation order."""

    type: str
    protocol: str
    src_port: int
    dst_port: int
    src_addr: str
    dst_addr: str


class Acl(TypedDict):
    """VRF-specific ACL on one ASIC."""

    oid: NotRequired[str]
    ace_count: NotRequired[int]
    vrfs: dict[VrfId, list[Ace]]


class ShowFedNatAclResult(TypedDict):
    """Global or per-ASIC NAT ACLs."""

    asics: NotRequired[dict[AsicId, Acl]]
    aces: NotRequired[list[Ace]]
    ace_count: NotRequired[int]
    oid: NotRequired[str]


_HEADER = "Type | Protocol | Src Port | Dst Port | Src Addr | Dst Addr |"
_FIELDS = "type protocol src_port dst_port src_addr dst_addr"


def _acl(lines: Lines) -> Acl:
    count = lines.number(r"Ace Count\s*:\s*(.+)")
    acl = Acl(vrfs={})
    if oid := lines.value(rf"Oid\s*:\s*({CELL})"):
        acl["oid"] = oid
    if count is not None:
        acl["ace_count"] = count
    for row in nat_rows(lines, _HEADER + " VRF |", _FIELDS + " vrf"):
        acl["vrfs"].setdefault(row.key("vrf"), []).append(row.entry(Ace))
    if not acl["vrfs"] and count != 0:
        raise ValueError(f"Missing NAT ACL rows before: {lines.next_line}")
    return acl


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) nat acl",
    doc_template="show platform software fed switch <switch> nat acl",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) nat acl",
    doc_template="show platform software fed <mode> nat acl",
)
class ShowFedNatAclParser(
    BaseParser[ShowFedNatAclResult, "ShowFedNatAclResultWithNulls"]
):
    """Parse FED NAT access lists."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedNatAclResult:
        """Read NAT access lists."""
        lines = fed_lines(output)
        if lines.next_line.startswith("Asic"):
            asics: dict[str, Acl] = {}
            for asic in table_rows(lines, r"Asic\s*:\s*(\d+)"):
                add(asics, asic[1], _acl(lines), asic[0])
            lines.finish()
            return {"asics": asics}
        aces = [row.entry(Ace) for row in nat_rows(lines, _HEADER, _FIELDS)]
        result = ShowFedNatAclResult(aces=aces)
        count = lines.number(r"Ace Count\s*:\s*(.+)")
        if count is not None:
            result["ace_count"] = count
        if not aces and count != 0:
            raise ValueError(f"Missing NAT ACL rows before: {lines.next_line}")
        if oid := lines.value(rf"Oid\s*:\s*({CELL})"):
            result["oid"] = oid
        lines.finish()
        return result
