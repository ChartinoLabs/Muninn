"""Parse IOS-XE FED ACL database entries."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SequenceNumber
from muninn.tags import ParserTag

from ._fed_acl import (
    AsicNumber,
    ClassGroupId,
    Direction,
    KeyField,
    KeyMask,
    detail_lines,
    key_masks,
)
from ._fields import add, is_placeholder
from ._security import NUMBER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_acl_info_db_detail import (
        ShowFedAclInfoDbDetailResultWithNulls,
    )


class Counter(TypedDict):
    """Counter object on one ASIC."""

    oid: NotRequired[str]
    count: NotRequired[int]


class Ace(TypedDict):
    """A single expansion of an ACL sequence."""

    key_mask: dict[KeyField, KeyMask]
    deny: NotRequired[str]
    counter_handle: NotRequired[str]
    counters: NotRequired[dict[AsicNumber, Counter]]
    action: NotRequired[str]
    logging: NotRequired[str]


class ClassGroup(TypedDict):
    """Class group for one direction."""

    cg_name: str
    feature: str
    protocol: str
    region_group: str
    sdk_handles: dict[AsicNumber, str]
    sequences: dict[SequenceNumber, list[Ace]]


class ShowFedAclInfoDbDetailResult(TypedDict):
    """Class groups indexed by ID and direction."""

    class_groups: dict[ClassGroupId, dict[Direction, ClassGroup]]


def _ace(lines: Lines) -> Ace:
    entry = Ace(key_mask=key_masks(lines))
    if legacy := lines.take(r"Result\s+deny:\s*(\S+)\s+Counter handle:\s*(\S+)"):
        if has_value(legacy[1]):
            entry["deny"] = legacy[1]
        if has_value(legacy[2]):
            entry["counter_handle"] = legacy[2]
        return entry
    while row := lines.take(
        rf"Counter handle:\s*\(asic:\s*(\d+)\s*,\s*OID:\s*(\S+)\s+\({NUMBER}\)\)"
    ):
        counter = Counter()
        if has_value(row[2]):
            counter["oid"] = row[2]
        if row[3]:
            counter["count"] = int(row[3])
        add(entry.setdefault("counters", {}), row[1], counter, row[0])
    result = lines.expect(r"Result\s+action:\s*(\S+)\s+Logging:\s*(\S+)")
    if not is_placeholder(result[1]):
        entry["action"] = result[1]
    if not is_placeholder(result[2]):
        entry["logging"] = result[2]
    return entry


_HANDLE = r"SDK-handle\(asic:\s*(\d+),\s*OID:\s*(\S+)\)"


def _header(lines: Lines, row: re.Match[str]) -> tuple[str, ClassGroup]:
    if row[4]:
        prefix = rf"\[CG ID {row[2]}\]\s+"
        feature = row[4]
        protocol = lines.expect(prefix + r"Prot:\s*(\S+)")[1]
        region = lines.expect(prefix + r"Region grp:\s*(\S+)")[1]
        info = lines.expect(prefix + r"Dir:\s*(\S+)\s+" + _HANDLE)
        direction = info[1]
        handles = {info[2]: info[3]}
    else:
        detail = lines.expect(r"Feature:\s*(\S+)\s+Prot:\s*(\S+)")
        feature, protocol = detail.groups()
        if row[1] and row[1] != feature:
            raise ValueError(f"Conflicting features: {row[0]} {detail[0]}")
        region, direction = lines.expect(r"Region grp:\s*(\S+)\s+Dir:\s*(\S+)").groups()
        handles = {}
        while handle := lines.take(_HANDLE):
            add(handles, handle[1], handle[2], handle[0])
        if not handles:
            raise ValueError(f"Expected SDK handle: {lines.next_line}")
    return direction, ClassGroup(
        cg_name=row[3],
        feature=feature,
        protocol=protocol,
        region_group=region,
        sdk_handles=handles,
        sequences={},
    )


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl "
    r"info db feature (?P<feature_name>[^\s|]+) dir "
    r"(?P<dir>[^\s|]+) cgid (?P<cg_id>[^\s|]+) detail",
    doc_template="show platform software fed switch <switch> acl info db "
    "feature <feature-name> dir <dir> cgid <cg-id> detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl "
    r"info db feature (?P<feature_name>[^\s|]+) dir "
    r"(?P<dir>[^\s|]+) detail",
    doc_template="show platform software fed switch <switch> acl info db "
    "feature <feature-name> dir <dir> detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl "
    r"info db feature (?P<feature_name>[^\s|]+) detail",
    doc_template="show platform software fed switch <switch> acl info db "
    "feature <feature-name> detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) acl info db detail",
    doc_template="show platform software fed <mode> acl info db detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl info db detail",
    doc_template="show platform software fed switch <switch> acl info db detail",
)
class ShowFedAclInfoDbDetailParser(
    BaseParser[ShowFedAclInfoDbDetailResult, "ShowFedAclInfoDbDetailResultWithNulls"]
):
    """Parse FED ACL database entries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedAclInfoDbDetailResult:
        """Read FED ACL database entries."""
        lines = detail_lines(output, "details")
        groups: dict[str, dict[str, ClassGroup]] = {}
        while lines.rows:
            row = lines.expect(
                r"\[(?:(\S+), )?CG ID:?\s*(-?\d+)\]\s+CG Name:\s*(.+?)"
                r"(?:\s+Feature:\s*(\S+))?"
            )
            direction, group = _header(lines, row)
            add(groups.setdefault(row[2], {}), direction, group, row[0])
            while seq := lines.take(r"Seq Num:\s*(\d+)"):
                # A single VACL sequence can expand to multiple match entries.
                entries = group["sequences"].setdefault(seq[1], [])
                entry = _ace(lines)
                if entry in entries:
                    raise ValueError(f"Duplicate ACE: {seq[0]} {entry}")
                entries.append(entry)
            if not group["sequences"]:
                raise ValueError(f"Missing sequence after {row[0]}: {lines.next_line}")
        if not groups:
            raise ValueError("Missing ACL class groups")
        return {"class_groups": groups}
