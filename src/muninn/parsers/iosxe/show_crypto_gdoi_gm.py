"""IOS-XE GDOI group member registrations and rekey statistics."""

import re
from collections import deque
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._gdoi import (
    GdoiLines,
    GroupName,
    MemberId,
    fields,
    insert,
    number,
    present,
)
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_gdoi_gm import ShowCryptoGdoiGmResultWithNulls


class Member(TypedDict, total=False):
    """Registration endpoints, status, and counters for one group member."""

    local_address: str
    local_port: int
    remote_address: str
    remote_port: int
    fvrf: str
    ivrf: str
    version: str
    registration_status: str
    registered_with: str
    re_registers_in_seconds: int | str
    succeeded_registration: int
    attempted_registration: int
    last_rekey_from: str
    last_rekey_seq_num: int
    unicast_rekey_received: int
    rekey_acks_sent: int
    rekey_received: str
    pfs_rekey_received: int
    dp_error_monitoring: str
    ipsec_init_reg_executed: int
    ipsec_init_reg_postponed: int
    active_tek_number: int
    sa_track: str
    fail_close_revert: str
    allowable_rekey_cipher: str
    allowable_rekey_hash: str
    allowable_transformtag: str


class MemberInformation(TypedDict, total=False):
    """Group settings and members, scoped by VRF when one is named."""

    ipsec_sa_direction: str
    acl_received_from_ks: str
    members: dict[MemberId, Member]
    vrfs: dict[VrfName, dict[MemberId, Member]]


class ShowCryptoGdoiGmResult(TypedDict):
    """Member information by group name."""

    groups: dict[GroupName, MemberInformation]


MEMBER_HEADER = r"Group Member Information For Group (\S+):"

_MEMBER_TEXT = {
    "Version": "version",
    "Registration status": "registration_status",
    "Registered with": "registered_with",
    "Last rekey from": "last_rekey_from",
    "Rekey Rcvd(hh:mm:ss)": "rekey_received",
    "Rekey Received": "rekey_received",
    "DP Error Monitoring": "dp_error_monitoring",
    "SA Track (OID/status)": "sa_track",
    "Fail-Close Revert": "fail_close_revert",
    "allowable rekey cipher": "allowable_rekey_cipher",
    "allowable rekey hash": "allowable_rekey_hash",
    "allowable transformtag": "allowable_transformtag",
}
_MEMBER_NUMBERS = {
    "Succeeded registration": "succeeded_registration",
    "Attempted registration": "attempted_registration",
    "Last rekey seq num": "last_rekey_seq_num",
    "Unicast rekey received": "unicast_rekey_received",
    "Rekey ACKs sent": "rekey_acks_sent",
    "PFS Rekey received": "pfs_rekey_received",
    "IPSEC init reg executed": "ipsec_init_reg_executed",
    "IPSEC init reg postponed": "ipsec_init_reg_postponed",
    "Active TEK Number": "active_tek_number",
}


_MEMBER_LABELS = (
    _MEMBER_TEXT.keys()
    | _MEMBER_NUMBERS.keys()
    | {
        "IPSec SA Direction",
        "ACL Received From KS",
        "Group member",
        "Local addr/port",
        "Remote addr/port",
        "fvrf/ivrf",
        "Re-registers in",
    }
)


def join_member_rows(output: str) -> str:
    """Keep a wrapped VRF on its member before filtering diagnostics."""
    return re.sub(r"(Group member\s*:\s*\S+)[ \t]*\r?\n\s*(?=vrf:)", r"\1 ", output)


def is_member_row(row: str) -> bool:
    """Keep member fields and section boundaries in either display."""
    return (
        row.startswith(("Group Member Information For Group ", "Rekey Rcvd(hh:mm:ss)"))
        or row.partition(":")[0].rstrip() in _MEMBER_LABELS
    )


def _pair(row: re.Match[str]) -> tuple[str, str]:
    # N/A can itself occupy either side of the slash.
    match = re.fullmatch(r"(N/A|[^/]*)/(N/A|[^/]*)", row[1], re.IGNORECASE)
    if not match:
        raise ValueError(f"Invalid GDOI pair: {row[0]}")
    return match[1].strip(), match[2].strip()


def read_endpoints(lines: GdoiLines) -> dict[str, str | int]:
    """Read the address and port pairs shared by members and rekey policies."""
    endpoints: dict[str, str | int] = {}
    for side in ("Local", "Remote"):
        row = lines.take(rf"{side} addr/port\s*:\s*(.+)")
        if not row or not present(row[1]):
            continue
        address, port = _pair(row)
        if present(address):
            endpoints[f"{side.lower()}_address"] = address
        if present(port):
            endpoints[f"{side.lower()}_port"] = number(port, row[0])
    return endpoints


def _member(lines: GdoiLines) -> Member:
    data = read_endpoints(lines)
    if (row := lines.take(r"fvrf/ivrf\s*:\s*(.+)")) and present(row[1]):
        fvrf, ivrf = _pair(row)
        if present(fvrf):
            data["fvrf"] = fvrf
        if present(ivrf):
            data["ivrf"] = ivrf
    data.update(
        fields(
            lines,
            _MEMBER_TEXT,
            _MEMBER_NUMBERS,
            timers={"Re-registers in": "re_registers_in_seconds"},
        )
    )
    return cast(Member, data)


def member_information(lines: GdoiLines) -> MemberInformation:
    """Read the member section common to the GM and full group displays."""
    info = cast(
        MemberInformation,
        fields(
            lines,
            {
                "IPSec SA Direction": "ipsec_sa_direction",
                "ACL Received From KS": "acl_received_from_ks",
            },
        ),
    )
    while row := lines.take(r"Group member\s*:\s*(\S+?)(?:\s*vrf:\s*(.*))?"):
        address, vrf = row.groups("")
        if present(vrf):
            members = info.setdefault("vrfs", {}).setdefault(vrf, {})
        else:
            members = info.setdefault("members", {})
        insert(members, address, _member(lines), row[0])
    if not info:
        raise ValueError(f"Missing group member information: {lines.next_line}")
    return info


@register(OS.CISCO_IOSXE, "show crypto gdoi gm")
class ShowCryptoGdoiGmParser(
    BaseParser[ShowCryptoGdoiGmResult, "ShowCryptoGdoiGmResultWithNulls"]
):
    """Parse IOS-XE show crypto gdoi gm output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoGdoiGmResult:
        """Read each group independently."""
        lines = GdoiLines(join_member_rows(output), cls.command)
        lines.rows = deque(filter(is_member_row, lines.rows))
        groups: dict[str, MemberInformation] = {}
        while lines.next_line:
            header = lines.expect(MEMBER_HEADER)
            insert(groups, header[1], member_information(lines), header[0])
        if not groups:
            raise ValueError("No GDOI group members")
        return {"groups": groups}
