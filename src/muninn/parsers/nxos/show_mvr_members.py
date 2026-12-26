"""Parse 'show mvr members' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._fields import interface_name
from muninn.parsers.nxos._routing import (
    insert,
    present,
)
from muninn.parsers.nxos._tables import raw_lines
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import GroupAddress, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_mvr_members import ShowMvrMembersResultWithNulls


class Membership(TypedDict):
    """Group status and member ports."""

    status: NotRequired[str]
    members: NotRequired[list[str]]


class ShowMvrMembersResult(TypedDict):
    """MVR membership by VLAN and group."""

    vlans: dict[VlanId, dict[GroupAddress, Membership]]


_ROW = re.compile(rf"(\d+) ({IPV4_ADDRESS}) ((?i:not set)|\S+)(?: (.+))?")


def _member_rows(rows: list[str], start: int) -> list[str]:
    result: list[str] = []
    for line in rows:
        if (
            result
            and not line[:start].strip()
            and re.match(INTERFACE_NAME, line.lstrip())
        ):
            result[-1] += " " + " ".join(line.split())
            continue
        # Preserve a blank status before the first member.
        if len(line[:start].split()) == 2 and line[start:].strip():
            line = line[:start] + " - " + line[start:]
        result.append(" ".join(line.split()))
    return result


@register(OS.CISCO_NXOS, "show mvr members")
class ShowMvrMembersParser(
    BaseParser[ShowMvrMembersResult, "ShowMvrMembersResultWithNulls"]
):
    """Parse 'show mvr members' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMvrMembersResult:
        """Parse 'show mvr members' output."""
        rows = raw_lines(output)
        if (
            not rows
            or " ".join(rows[0].split()) != "MVR-VLAN Group Address Status Members"
        ):
            raise ValueError(f"Expected MVR membership columns: {rows[:1]}")
        vlans: dict[str, dict[str, Membership]] = {}
        start = rows[0].index("Members")
        for line in _member_rows(rows[1:], start):
            if SEPARATOR_DASH_SPACE_RE.fullmatch(line):
                continue
            if not (match := _ROW.fullmatch(line)):
                raise ValueError(f"Invalid MVR membership: {line}")
            entry: Membership = {}
            if present(match[3]):
                entry["status"] = match[3]
            if present(match[4]):
                entry["members"] = [
                    interface_name(name, line) for name in match[4].split()
                ]
            insert(vlans.setdefault(match[1], {}), match[2], entry, line)
        if not vlans:
            raise ValueError("Missing MVR memberships")
        return {"vlans": vlans}
