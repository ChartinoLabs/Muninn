"""IOS-XE cooperative GDOI key server sender IDs."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._gdoi import (
    GdoiLines,
    GroupName,
    KeyServerAddress,
    fields,
    insert,
    present,
    sid_groups,
    sid_length,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_gdoi_ks_coop_identifier import (
        ShowCryptoGdoiKsCoopIdentifierResultWithNulls,
    )


class KeyServer(TypedDict, total=False):
    """Role, status, and sender ID state of one cooperative server."""

    ks_role: str
    ks_status: str
    next_sid_client_operation: str
    re_initializing: str
    kssid_overlap: str
    cfg_sid_length_bits: int
    cfg_group_size: str
    used_sid_length_bits: int
    used_group_size: str
    current_kssid_in_use: str
    kssids_assigned: str
    kssids_used: str
    old_kssids_used: str


class CoopGroup(TypedDict, total=False):
    """Local and peer servers by address."""

    local: dict[KeyServerAddress, KeyServer]
    peers: dict[KeyServerAddress, KeyServer]


class ShowCryptoGdoiKsCoopIdentifierResult(TypedDict):
    """Cooperative key server sender ID reports by group name."""

    groups: dict[GroupName, CoopGroup]


def _server(lines: GdoiLines) -> KeyServer:
    data = fields(
        lines,
        {
            "Next SID Client Operation": "next_sid_client_operation",
            "Re-initializing": "re_initializing",
            "KSSID Overlap": "kssid_overlap",
        },
    )
    data.update(sid_length(lines, " Cfg"))
    data.update(sid_length(lines, " Used"))
    data.update(
        fields(
            lines,
            {
                "Current KSSID In-Use": "current_kssid_in_use",
                "KSSID(s) Assigned": "kssids_assigned",
                "KSSID(s) Used": "kssids_used",
                "Old KSSID(s) Used": "old_kssids_used",
            },
        )
    )
    return cast(KeyServer, data)


def _group(lines: GdoiLines) -> CoopGroup:
    group = CoopGroup()
    while row := lines.take(
        r"(Local|Peer) KS Role:\s*([^,]*?)\s*,\s*\1 KS Status:\s*(.*)"
    ):
        address = lines.expect(rf"{row[1]} Address\s*:\s*(\S+)")
        server = _server(lines)
        if present(row[2]):
            server["ks_role"] = row[2]
        if present(row[3]):
            server["ks_status"] = row[3]
        servers = (
            group.setdefault("local", {})
            if row[1] == "Local"
            else group.setdefault("peers", {})
        )
        insert(servers, address[1], server, address[0])
    return group


@register(OS.CISCO_IOSXE, "show crypto gdoi ks coop identifier detail")
@register(OS.CISCO_IOSXE, "show crypto gdoi ks coop identifier")
class ShowCryptoGdoiKsCoopIdentifierParser(
    BaseParser[
        ShowCryptoGdoiKsCoopIdentifierResult,
        "ShowCryptoGdoiKsCoopIdentifierResultWithNulls",
    ]
):
    """Parse cooperative key server sender ID reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoGdoiKsCoopIdentifierResult:
        """Collect local and peer servers independently."""
        return {
            "groups": sid_groups(
                output, cls.command, r"COOP-KS Sender ID \(SID\)", _group
            )
        }
