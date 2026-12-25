"""IOS-XE GDOI key server configuration and local redundancy."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._gdoi import GdoiLines, GroupName, fields, insert, present
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_gdoi_ks import ShowCryptoGdoiKsResultWithNulls


class Redundancy(TypedDict, total=False):
    """Local key server status and versions."""

    status: str
    local_address: str
    local_priority: int
    local_ks_status: str
    local_ks_role: str
    local_ks_version: str
    local_coop_version: str


class KeyServerGroup(TypedDict, total=False):
    """Registration, rekey, and access settings for a group."""

    re_auth_on_new_crl: str
    group_identity: str
    group_type: str
    group_members: int
    rekey_acknowledgement_cfg: str
    ipsec_sa_direction: str
    ip_d3p_window: str
    split_resiliency_factor: int
    ckm_status: str
    acl_configured: list[str]
    redundancy: Redundancy


class ShowCryptoGdoiKsResult(TypedDict):
    """Reported registration total and key server groups."""

    total_group_members_registered: NotRequired[int]
    groups: dict[GroupName, KeyServerGroup]


def _group(lines: GdoiLines, name: str) -> KeyServerGroup:
    label = lines.take(r"Group Name\s*:\s*(\S+)")
    if label and label[1] != name:
        raise ValueError(f"Mismatched key server group: {label[0]}")
    group = cast(
        KeyServerGroup,
        fields(
            lines,
            {
                "Re-auth on new CRL": "re_auth_on_new_crl",
                "Group Identity": "group_identity",
                "Group Type": "group_type",
                "Rekey Acknowledgement Cfg": "rekey_acknowledgement_cfg",
                "IPSec SA Direction": "ipsec_sa_direction",
                "IP D3P Window": "ip_d3p_window",
                "CKM status": "ckm_status",
            },
            {
                "Group Members": "group_members",
                "Split Resiliency Factor": "split_resiliency_factor",
            },
        ),
    )
    if lines.take("ACL Configured:"):
        while acl := lines.take(r"access-list\s+(\S+)"):
            if present(acl[1]):
                group.setdefault("acl_configured", []).append(acl[1])
    if status := lines.take(r"Redundancy\s*:\s*(.*)"):
        redundancy = cast(
            Redundancy,
            fields(
                lines,
                {
                    "Local Address": "local_address",
                    "Local KS Status": "local_ks_status",
                    "Local KS Role": "local_ks_role",
                    "Local KS Version": "local_ks_version",
                    "Local COOP Version": "local_coop_version",
                },
                {"Local Priority": "local_priority"},
            ),
        )
        if present(status[1]):
            redundancy["status"] = status[1]
        if redundancy:
            group["redundancy"] = redundancy
    return group


@register(OS.CISCO_IOSXE, "show crypto gdoi ks detail")
@register(OS.CISCO_IOSXE, "show crypto gdoi ks")
class ShowCryptoGdoiKsParser(
    BaseParser[ShowCryptoGdoiKsResult, "ShowCryptoGdoiKsResultWithNulls"]
):
    """Parse IOS-XE show crypto gdoi ks output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoGdoiKsResult:
        """Preserve the printed total independently of the groups shown."""
        lines = GdoiLines(output, r"show crypto gdoi ks(?: detail)?")
        result = ShowCryptoGdoiKsResult(groups={})
        total = lines.number(r"Total group members registered to this box:\s*(.+)")
        if total is not None:
            result["total_group_members_registered"] = total
        while lines.next_line:
            header = lines.expect(r"Key Server Information For Group (\S+):")
            insert(result["groups"], header[1], _group(lines, header[1]), header[0])
        if not result["groups"]:
            raise ValueError("No GDOI key server groups")
        return result
