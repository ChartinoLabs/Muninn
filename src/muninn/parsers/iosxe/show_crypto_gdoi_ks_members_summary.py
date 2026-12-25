"""IOS-XE GDOI member summaries by key server."""

from ipaddress import ip_address
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._gdoi import (
    GdoiLines,
    GroupName,
    KeyServerAddress,
    MemberId,
    expect_header,
    insert,
    number,
    present,
    table_cells,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_gdoi_ks_members_summary import (
        ShowCryptoGdoiKsMembersSummaryResultWithNulls,
    )


class MemberSummary(TypedDict, total=False):
    """Member version and rekey counts."""

    version: str
    rekey_sent: int
    rekey_ack_missed: int


class ServerSummary(TypedDict, total=False):
    """Group member database state and membership of one server."""

    gmdb_state: str
    group_members: int
    members: dict[MemberId, MemberSummary]


class GroupSummary(TypedDict, total=False):
    """Reported membership total and key server tables."""

    group_id: str
    group_members: int
    key_servers: dict[KeyServerAddress, ServerSummary]


class ShowCryptoGdoiKsMembersSummaryResult(TypedDict):
    """Member summaries by GDOI group name."""

    groups: dict[GroupName, GroupSummary]


def _members(lines: GdoiLines, starts: list[int]) -> dict[str, MemberSummary]:
    members: dict[str, MemberSummary] = {}
    while row := lines.take(r"([\da-fA-F:.]+)(?:\s+(.+))?"):
        try:
            ip_address(row[1])
        except ValueError as exc:
            raise ValueError(f"Invalid GDOI member ID: {row[0]}") from exc
        raw = row[0]
        if not row[2] and len(raw) >= starts[1]:
            raw += " " + lines.expect(r"\S+\s+\S+\s+\S+")[0]
        address, version, sent, missed = table_cells(raw, starts)
        member: MemberSummary = {}
        if present(version):
            member["version"] = version
        if present(sent):
            member["rekey_sent"] = number(sent, raw)
        if present(missed):
            member["rekey_ack_missed"] = number(missed, raw)
        insert(members, address, member, raw)
    return members


def _group(lines: GdoiLines) -> GroupSummary:
    group: GroupSummary = {}
    while row := lines.take(
        r"Key Server ID:\s*(\S+), GMDB state:\s*([^,]*), Group Members:\s*(.*)"
    ):
        server: ServerSummary = {}
        if present(row[2]):
            server["gmdb_state"] = row[2]
        if present(row[3]):
            server["group_members"] = number(row[3], row[0])
        if heading := lines.take(
            r"(Member ID)\s+(Version)\s+(Rekey sent)\s+(Rekey Ack missed)"
        ):
            server["members"] = _members(lines, [heading.start(i) for i in range(1, 5)])
        insert(group.setdefault("key_servers", {}), row[1], server, row[0])
    return group


@register(OS.CISCO_IOSXE, "show crypto gdoi ks members summary")
class ShowCryptoGdoiKsMembersSummaryParser(
    BaseParser[
        ShowCryptoGdoiKsMembersSummaryResult,
        "ShowCryptoGdoiKsMembersSummaryResultWithNulls",
    ]
):
    """Parse IOS-XE show crypto gdoi ks members summary output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoGdoiKsMembersSummaryResult:
        """Scope each member table to its group and key server."""
        lines = GdoiLines(output, cls.command)
        lines.expect(r"Group Member Information\s*:")
        groups: dict[str, GroupSummary] = {}
        while lines.next_line:
            row = expect_header(
                lines, r"Group Name:\s*(\S+), ID:\s*([^,]*), Group Members:\s*(.*)"
            )
            group = _group(lines)
            if present(row[2]):
                group["group_id"] = row[2]
            if present(row[3]):
                group["group_members"] = number(row[3], row[0])
            insert(groups, row[1], group, row[0])
        if not groups:
            raise ValueError("No GDOI member summaries")
        return {"groups": groups}
