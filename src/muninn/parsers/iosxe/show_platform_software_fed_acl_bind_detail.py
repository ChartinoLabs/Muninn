"""Parse IOS-XE FED ACL binding details."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fed_acl import (
    Direction,
    Feature,
    ObjectId,
    Protocol,
    SdkAcl,
    detail_lines,
    sdk_acls,
)
from ._fields import add
from ._security import PLACEHOLDER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_acl_bind_detail import (
        ShowFedAclBindDetailResultWithNulls,
    )


class Binding(TypedDict):
    """Bound class group with database status or SDK entries."""

    cg_id: NotRequired[str]
    cg_name: NotRequired[str]
    status: NotRequired[str]
    src_og_lkup_hdl: NotRequired[str]
    dst_og_lkup_hdl: NotRequired[str]
    acls: NotRequired[dict[ObjectId, list[SdkAcl]]]


class ShowFedAclBindDetailResult(TypedDict):
    """Bindings by interface, direction, feature, and protocol."""

    interfaces: dict[
        InterfaceName, dict[Direction, dict[Feature, dict[Protocol, Binding]]]
    ]


def _binding(lines: Lines) -> Binding:
    entry = Binding()
    if key := lines.expect(rf"CG ID\s*:\s*(?:(-?\d+)|{PLACEHOLDER})")[1]:
        entry["cg_id"] = key
    if name := lines.value(r"CG Name\s*:\s*(.*)"):
        entry["cg_name"] = name
    if lines.next_line.startswith("ACL ("):
        entry["acls"] = sdk_acls(lines)
    else:
        if status := lines.value(r"Status\s*:\s*(.*)"):
            entry["status"] = status
        if src := lines.value(r"Src_og_lkup_hdl\s*:\s*(\S+)"):
            entry["src_og_lkup_hdl"] = src
        if dst := lines.value(r"Dst_og_lkup_hdl\s*:\s*(\S+)"):
            entry["dst_og_lkup_hdl"] = dst
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl "
    r"bind sdk if-id (?P<if_id>[^\s|]+) detail",
    doc_template="show platform software fed switch <switch> acl bind sdk "
    "if-id <if-id> detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl "
    r"bind sdk feature (?P<feature_name>[^\s|]+) detail",
    doc_template="show platform software fed switch <switch> acl bind sdk "
    "feature <feature-name> detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl bind sdk detail",
    doc_template="show platform software fed switch <switch> acl bind sdk detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl "
    r"bind sdk interface (?P<interface>[^\s|]+(?:\s+\d[^\s|]*)?) "
    r"feature (?P<feature>[^\s|]+) dir (?P<dir>[^\s|]+) detail "
    r"asic (?P<asic>[^\s|]+)",
    doc_template="show platform software fed switch <switch> acl bind sdk "
    "interface <interface> feature <feature> dir <dir> detail "
    "asic <asic>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl "
    r"bind db interface (?P<interface>[^\s|]+(?:\s+\d[^\s|]*)?) "
    r"feature (?P<feature>[^\s|]+) dir (?P<dir>[^\s|]+) detail "
    r"asic (?P<asic>[^\s|]+)",
    doc_template="show platform software fed switch <switch> acl bind db "
    "interface <interface> feature <feature> dir <dir> detail "
    "asic <asic>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl "
    r"bind db if-id (?P<if_id>[^\s|]+) detail",
    doc_template="show platform software fed switch <switch> acl bind db if-id "
    "<if-id> detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) acl bind db detail",
    doc_template="show platform software fed <mode> acl bind db detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl bind db detail",
    doc_template="show platform software fed switch <switch> acl bind db detail",
)
class ShowFedAclBindDetailParser(
    BaseParser[ShowFedAclBindDetailResult, "ShowFedAclBindDetailResultWithNulls"]
):
    """Parse FED ACL binding details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedAclBindDetailResult:
        """Read FED ACL binding details."""
        lines = detail_lines(output, "Bind details")
        result = ShowFedAclBindDetailResult(interfaces={})
        while lines.rows:
            row = lines.expect(r"Interface Name:\s*(\S+)")
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            direction = lines.expect(r"Direction:\s*(\S+)")
            feature = lines.expect(r"Feature\s*:\s*(\S+)")
            protocol = lines.expect(r"Protocol\s*:\s*(\S+)")
            features = (
                result["interfaces"].setdefault(name, {}).setdefault(direction[1], {})
            )
            add(
                features.setdefault(feature[1], {}),
                protocol[1],
                _binding(lines),
                row[0],
            )
        if not result["interfaces"]:
            raise ValueError("Missing ACL bindings")
        return result
