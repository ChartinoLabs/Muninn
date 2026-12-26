"""Parse IOS-XE IPsec object counts."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines, counter_fields
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_ipsec_fp_active_inventory import (
        ShowPlatformSoftwareIpsecFpActiveInventoryResultWithNulls,
    )


class ShowPlatformSoftwareIpsecFpActiveInventoryResult(TypedDict, total=False):
    """Inventory counts for each reported IPsec object type."""

    intf_count: int
    sadb_count: int
    acl_count: int
    ace_count: int
    spd_count: int
    spd_map_count: int
    crypto_map_count: int
    dh_key_pair_count: int
    ike_sa_count: int
    flow_count: int
    sa_cont_count: int
    peer_count: int


_LABELS = {
    "intf count": "intf_count",
    "sadb count": "sadb_count",
    "acl count": "acl_count",
    "ace count": "ace_count",
    "spd count": "spd_count",
    "spd map count": "spd_map_count",
    "crypto map count": "crypto_map_count",
    "DH key pair count": "dh_key_pair_count",
    "IKE SA count": "ike_sa_count",
    "flow count": "flow_count",
    "sa cont count": "sa_cont_count",
    "peer count": "peer_count",
}


@register(OS.CISCO_IOSXE, "show platform software ipsec fp active inventory")
class ShowPlatformSoftwareIpsecFpActiveInventoryParser(
    BaseParser[
        ShowPlatformSoftwareIpsecFpActiveInventoryResult,
        "ShowPlatformSoftwareIpsecFpActiveInventoryResultWithNulls",
    ]
):
    """Parse IPsec object counts."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.VPN, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareIpsecFpActiveInventoryResult:
        """Read inventory counters by label."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect("IPsec objects counts:")
        # Treat a blank labeled counter like a dash, retaining duplicate checks.
        rows = [line + " -" if line.endswith(":") else line for line in lines.rows]
        counts = counter_fields(rows, _LABELS)
        if not counts:
            raise ValueError("Missing IPsec object counts")
        return cast(ShowPlatformSoftwareIpsecFpActiveInventoryResult, counts)
