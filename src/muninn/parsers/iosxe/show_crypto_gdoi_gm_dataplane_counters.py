"""Data-plane packet counters for IOS-XE GDOI groups."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._gdoi import GdoiLines, GroupName, fields, insert
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_gdoi_gm_dataplane_counters import (
        ShowCryptoGdoiGmDataplaneCountersResultWithNulls,
    )


class PacketCounters(TypedDict, total=False):
    """Packet counts by operation and direction."""

    encrypt: int
    decrypt: int
    tagged_send: int
    untagged_rcv: int
    no_sa_send: int
    invalid_sa_rcv: int
    encaps_fail_send: int
    decap_fail_rcv: int
    invalid_prot_rcv: int
    verify_fail_rcv: int
    not_tagged_send: int
    not_untagged_rcv: int
    internal_err_send: int
    internal_err_rcv: int


class ShowCryptoGdoiGmDataplaneCountersResult(TypedDict):
    """Data-plane statistics by group name."""

    groups: dict[GroupName, PacketCounters]


_COUNTERS = {
    "#pkts encrypt": "encrypt",
    "#pkts decrypt": "decrypt",
    "#pkts tagged (send)": "tagged_send",
    "#pkts untagged (rcv)": "untagged_rcv",
    "#pkts no sa (send)": "no_sa_send",
    "#pkts invalid sa (rcv)": "invalid_sa_rcv",
    "#pkts encaps fail (send)": "encaps_fail_send",
    "#pkts decap fail (rcv)": "decap_fail_rcv",
    "#pkts invalid prot (rcv)": "invalid_prot_rcv",
    "#pkts verify fail (rcv)": "verify_fail_rcv",
    "#pkts not tagged (send)": "not_tagged_send",
    "#pkts not untagged (rcv)": "not_untagged_rcv",
    "#pkts internal err (send)": "internal_err_send",
    "#pkts internal err (rcv)": "internal_err_rcv",
}


@register(OS.CISCO_IOSXE, "show crypto gdoi gm dataplan counter")
@register(OS.CISCO_IOSXE, "show crypto gdoi gm dataplane counters")
class ShowCryptoGdoiGmDataplaneCountersParser(
    BaseParser[
        ShowCryptoGdoiGmDataplaneCountersResult,
        "ShowCryptoGdoiGmDataplaneCountersResultWithNulls",
    ]
):
    """Parse IOS-XE show crypto gdoi gm dataplane counters output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoGdoiGmDataplaneCountersResult:
        """Keep both columns of each packet counter row."""
        command = r"show crypto gdoi gm (?:dataplan counter|dataplane counters)"
        lines = GdoiLines(output, command)
        groups: dict[str, PacketCounters] = {}
        while lines.next_line:
            header = lines.expect(r"Data-plane statistics for group (\S+):")
            data = fields(lines, {}, _COUNTERS, separator=r"\s+(?=#pkts )")
            if not data:
                raise ValueError(f"Missing packet counters: {lines.next_line}")
            insert(groups, header[1], cast(PacketCounters, data), header[0])
        if not groups:
            raise ValueError("No GDOI packet counters")
        return {"groups": groups}
