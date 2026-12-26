"""Parse IOS-XE LISP RLOC membership output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import add
from ._lisp_reports import SERVICE
from ._lisp_tables import InstanceId, Locator, RouterId, reports
from ._security import IP_ADDRESS, NUMBER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_rloc_members import (
        ShowLispRlocMembersResultWithNulls,
    )


class Member(TypedDict):
    """Origin and validity of a routing locator."""

    origin: NotRequired[str]
    valid: NotRequired[str]


class Membership(TypedDict):
    """Reported membership counts and distribution status."""

    disabled_eid_table: NotRequired[str]
    valid: NotRequired[int]
    total: NotRequired[int]
    distribution: NotRequired[str]
    members: NotRequired[dict[Locator, Member]]


class ShowLispRlocMembersResult(TypedDict):
    """RLOC membership by router and instance."""

    routers: dict[RouterId, dict[InstanceId, Membership]]


def _membership(lines: Lines) -> Membership:
    counts = lines.expect(
        rf"Entries: {NUMBER} valid / {NUMBER} total, Distribution (.+)"
    )
    table: Membership = {"members": {}}
    if counts[1]:
        table["valid"] = int(counts[1])
    if counts[2]:
        table["total"] = int(counts[2])
    if has_value(counts[3]):
        table["distribution"] = counts[3]
    _members(lines, table)
    return table


def _members(lines: Lines, table: Membership) -> None:
    header = lines.expect(r"RLOC\s+Origin\s+Valid")[0]
    while lines.rows:
        if re.fullmatch(IP_ADDRESS, lines.next_line) and len(lines.rows) > 1:
            address = lines.rows.popleft()
            lines.rows[0] = address + " " + lines.next_line
        item = lines.expect(rf"({IP_ADDRESS})\s+(.+)")
        origin, valid = item[2], ""
        if item.start(2) >= header.index("Valid"):
            origin, valid = "", origin
        elif fields := re.fullmatch(r"(.+?)\s{2,}(\S+)", origin):
            origin, valid = fields.groups()
        elif " " in origin and item.start(2) < header.index("Origin"):
            origin, valid = origin.rsplit(None, 1)
        member: Member = {}
        if has_value(origin):
            member["origin"] = origin
        if has_value(valid):
            member["valid"] = valid
        add(table["members"], item[1], member, item[0])


@register(
    OS.CISCO_IOSXE,
    rf"show lisp all instance-id (?P<instance_id>\d+|\*) service {SERVICE} rloc "
    rf"members",
    doc_template="show lisp all instance-id <instance-id> service <service> rloc "
    "members",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp all instance-id (?P<instance_id>\d+|\*) "
    rf"{SERVICE} server rloc members",
    doc_template="show lisp all instance-id <instance-id> <service> "
    "server rloc members",
)
class ShowLispRlocMembersParser(
    BaseParser[ShowLispRlocMembersResult, "ShowLispRlocMembersResultWithNulls"]
):
    """Parse LISP RLOC membership reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispRlocMembersResult:
        """Read the reported LISP RLOC membership."""
        result: ShowLispRlocMembersResult = {"routers": {}}
        for router, banner, lines in reports(output):
            entries = result["routers"].setdefault(router, {})
            if banner and (
                disabled := lines.take(r"% EID table not enabled for (MAC)\.")
            ):
                add(entries, banner, {"disabled_eid_table": disabled[1]}, disabled[0])
                continue
            row = lines.expect(
                rf"LISP RLOC Membership for router lisp {router} IID (\d+)"
            )
            if banner and banner != row[1]:
                raise ValueError(f"Inconsistent IID: {row[0]}")
            add(entries, row[1], _membership(lines), row[0])
        return result
