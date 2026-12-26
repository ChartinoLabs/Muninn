"""IOS-XE GDOI group member sender IDs and requests."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._gdoi import (
    GdoiLines,
    GroupName,
    MemberId,
    fields,
    insert,
    present,
    sid_groups,
    sid_length,
)
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_gdoi_gm_identifier import (
        ShowCryptoGdoiGmIdentifierResultWithNulls,
    )


class SidRequest(TypedDict, total=False):
    """Parameters for the next sender ID request."""

    tek_lifetime_seconds: int | str
    sid_length_bits: int
    group_size: str


class Member(TypedDict, total=False):
    """Current sender IDs and request parameters."""

    transform_mode: str
    sids_last_requested: int
    current_sids: str
    next_sid_request: SidRequest


class MemberGroup(TypedDict, total=False):
    """Members scoped by VRF when one is named."""

    members: dict[MemberId, Member]
    vrfs: dict[VrfName, dict[MemberId, Member]]


class ShowCryptoGdoiGmIdentifierResult(TypedDict):
    """Sender ID reports by group name."""

    groups: dict[GroupName, MemberGroup]


def _member(lines: GdoiLines) -> Member:
    member = cast(
        Member,
        fields(
            lines,
            {"Transform Mode": "transform_mode", "CURRENT SIDs": "current_sids"},
            {"# of SIDs Last Requested": "sids_last_requested"},
        ),
    )
    if lines.take("NEXT SID REQUEST:"):
        request = fields(lines, {}, timers={"TEK Lifetime": "tek_lifetime_seconds"})
        request.update(sid_length(lines))
        if request:
            member["next_sid_request"] = cast(SidRequest, request)
    return member


def _group(lines: GdoiLines) -> MemberGroup:
    group = MemberGroup()
    while row := lines.take(r"Group Member:\s*(\S+?)(?:\s*vrf:\s*(.*))?"):
        address, vrf = row.groups("")
        if row[2] is None and (wrapped := lines.take(r"vrf:\s*(.*)")):
            vrf = wrapped[1]
        if present(vrf):
            members = group.setdefault("vrfs", {}).setdefault(vrf, {})
        else:
            members = group.setdefault("members", {})
        insert(members, address, _member(lines), row[0])
    return group


@register(OS.CISCO_IOSXE, "show crypto gdoi gm identifier detail")
@register(OS.CISCO_IOSXE, "show crypto gdoi gm identifier")
class ShowCryptoGdoiGmIdentifierParser(
    BaseParser[
        ShowCryptoGdoiGmIdentifierResult, "ShowCryptoGdoiGmIdentifierResultWithNulls"
    ]
):
    """Parse group member sender ID reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoGdoiGmIdentifierResult:
        """Index each member within its group and optional VRF."""
        return {
            "groups": sid_groups(output, cls.command, r"GM Sender ID \(SID\)", _group)
        }
