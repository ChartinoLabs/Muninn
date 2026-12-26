"""IOS-XE GDOI group rekeys and member sequence histories."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._gdoi import (
    CELL,
    GdoiLines,
    GroupName,
    KeyServerAddress,
    MemberId,
    fields,
    insert,
    number,
    present,
    timer,
)
from muninn.parsers.iosxe._security import IP_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_gdoi_ks_members import (
        ShowCryptoGdoiKsMembersResultWithNulls,
    )


class Member(TypedDict, total=False):
    """One registered member and its ordered sequence numbers."""

    gm_version: str
    group_id: str
    group_type: str
    gm_state: str
    rekeys_sent: int
    rekeys_retries: int
    rekey_acks_rcvd: int
    rekey_acks_missed: int
    sent_seq_num: list[int]
    rcvd_seq_num: list[int]


class KeyServer(TypedDict):
    """Registrations reported for a key server."""

    members: dict[MemberId, Member]


class MemberGroup(TypedDict, total=False):
    """Group-level rekey statistics and individual member records."""

    rekeys_sent: int
    retransmits_during_last_rekey: int
    last_rekey_duration_ms: int | str
    key_servers: dict[KeyServerAddress, KeyServer]


class ShowCryptoGdoiKsMembersResult(TypedDict):
    """Key server membership by group name."""

    groups: dict[GroupName, MemberGroup]
    lookup_messages: NotRequired[list[str]]


def _sequence(lines: GdoiLines, direction: str) -> list[int] | None:
    row = lines.take(rf"{direction} seq num\s*:\s*(.+)")
    if not row or not present(row[1]):
        return None
    return [number(value, row[0]) for value in CELL.findall(row[1]) if present(value)]


def _member(lines: GdoiLines, name: str, version: str) -> tuple[str, Member]:
    data = fields(
        lines,
        {
            "Group ID": "group_id",
            "Group Name": "group_name",
            "Group Type": "group_type",
            "GM State": "gm_state",
            "Key Server ID": "key_server_id",
        },
        {
            "Rekeys sent": "rekeys_sent",
            "Rekeys retries": "rekeys_retries",
            "Rekey Acks Rcvd": "rekey_acks_rcvd",
            "Rekey Acks missed": "rekey_acks_missed",
        },
    )
    if (printed := data.pop("group_name", name)) != name:
        raise ValueError(f"Mismatched Group Name: {printed} for {name}")
    server = data.pop("key_server_id", None)
    if not isinstance(server, str):
        raise ValueError(f"Missing key server ID for {name}: {lines.next_line}")
    member = cast(Member, data)
    if present(version):
        member["gm_version"] = version
    if sent := _sequence(lines, "Sent"):
        member["sent_seq_num"] = sent
    if received := _sequence(lines, "Rcvd"):
        member["rcvd_seq_num"] = received
    return server, member


def _group(lines: GdoiLines, name: str) -> MemberGroup:
    group: MemberGroup = {}
    retries = lines.take(
        r"Number of retransmits during the last rekey for group (\S+)\s*:\s*(.*)"
    )
    duration = lines.take(
        r"Duration of the last rekey for group (\S+)\s*:\s*(.*?)(?: msec)?"
    )
    for row in (retries, duration):
        if row and row[1] != name:
            raise ValueError(f"Mismatched group: {row[0]}")
    if retries and present(retries[2]):
        group["retransmits_during_last_rekey"] = number(retries[2], retries[0])
    if duration and present(duration[2]):
        group["last_rekey_duration_ms"] = timer(duration[2], duration[0])
    while header := lines.take(
        r"Group Member ID\s*:\s*(\S+)(?:\s+GM Version:\s*(.*))?"
    ):
        server, member = _member(lines, name, header[2] or "")
        servers = group.setdefault("key_servers", {})
        members = servers.setdefault(server, {"members": {}})["members"]
        insert(members, header[1], member, header[0])
    return group


@register(
    OS.CISCO_IOSXE,
    rf"show crypto gdoi ks members (?P<member>{IP_ADDRESS})",
    doc_template="show crypto gdoi ks members <member>",
)
@register(OS.CISCO_IOSXE, "show crypto gdoi ks members")
class ShowCryptoGdoiKsMembersParser(
    BaseParser[ShowCryptoGdoiKsMembersResult, "ShowCryptoGdoiKsMembersResultWithNulls"]
):
    """Parse IOS-XE show crypto gdoi ks members output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoGdoiKsMembersResult:
        """Keep the group counts separate from the member counters."""
        lines = GdoiLines(
            output, rf"(?:show crypto|sh cry) gdoi ks members(?: {IP_ADDRESS})?"
        )
        groups: dict[str, MemberGroup] = {}
        result = ShowCryptoGdoiKsMembersResult(groups=groups)
        while lines.next_line:
            if message := lines.take("Group Member not Found"):
                result.setdefault("lookup_messages", []).append(message[0])
                continue
            header = lines.expect(r"Number of rekeys sent for group (\S+)\s*:\s*(.*)")
            group = _group(lines, header[1])
            if present(header[2]):
                group["rekeys_sent"] = number(header[2], header[0])
            insert(groups, header[1], group, header[0])
        if not groups:
            raise ValueError("No GDOI member groups")
        return result
