"""IOS-XE GDOI key server sender IDs."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._gdoi import (
    GdoiLines,
    GroupName,
    fields,
    sid_groups,
    sid_length,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_gdoi_ks_identifier import (
        ShowCryptoGdoiKsIdentifierResultWithNulls,
    )


class KeyServerGroup(TypedDict, total=False):
    """Sender ID settings and allocations for one group."""

    transform_mode: str
    re_initializing: str
    sid_length_bits: int
    group_size: str
    current_kssid_in_use: str
    last_gmsid_used: str
    kssids_assigned: str
    kssids_used: str
    old_kssids_used: str
    available_kssids: str
    remaining_sids: str


class ShowCryptoGdoiKsIdentifierResult(TypedDict):
    """Key server sender IDs by group name."""

    groups: dict[GroupName, KeyServerGroup]


def _group(lines: GdoiLines) -> KeyServerGroup:
    data = fields(
        lines,
        {"Transform Mode": "transform_mode", "Re-initializing": "re_initializing"},
    )
    data.update(sid_length(lines))
    data.update(
        fields(
            lines,
            {
                "Current KSSID In-Use": "current_kssid_in_use",
                "Last GMSID Used": "last_gmsid_used",
                "KSSID(s) Assigned": "kssids_assigned",
                "KSSID(s) Used": "kssids_used",
                "KSSID(s) Used (Old)": "old_kssids_used",
                "Available KSSID(s)": "available_kssids",
                "REMAINING SIDs": "remaining_sids",
            },
        )
    )
    return cast(KeyServerGroup, data)


@register(OS.CISCO_IOSXE, "show crypto gdoi ks identifier detail")
@register(OS.CISCO_IOSXE, "show crypto gdoi ks identifier")
class ShowCryptoGdoiKsIdentifierParser(
    BaseParser[
        ShowCryptoGdoiKsIdentifierResult, "ShowCryptoGdoiKsIdentifierResultWithNulls"
    ]
):
    """Parse key server sender ID reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoGdoiKsIdentifierResult:
        """Read each group's settings and any allocation details."""
        return {
            "groups": sid_groups(output, cls.command, r"KS Sender ID \(KSSID\)", _group)
        }
