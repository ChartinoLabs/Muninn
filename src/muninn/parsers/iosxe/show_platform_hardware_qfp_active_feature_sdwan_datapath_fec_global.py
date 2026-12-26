"""Parse IOS-XE QFP global SD-WAN FEC statistics."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._qfp_fields import fields
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_sdwan_datapath_fec_global import (  # noqa: E501
        ShowQfpSdwanFecGlobalResultWithNulls,
    )


class ShowQfpSdwanFecGlobalResult(TypedDict, total=False):
    """FEC chunk pointers and datapath counters."""

    ses_chunk_head: str
    pak_chunk_head: str
    ses_add: int
    ses_del: int
    ses_alloc_fail: int
    ses_mem_req: int
    ses_mem_req_resp: int
    ses_mem_ret: int
    pkt_alloc: int
    pkt_free: int
    pkt_alloc_fail: int
    pak_mem_req: int
    pak_mem_req_resp: int
    pak_mem_ret: int
    win_seq_err: int
    mem_to_pkt_err: int
    fec_encap_err: int
    fec_decap_err: int
    fec_compute_err: int
    reconstruct_miss: int
    fec_recycle_err: int
    data_recycle_err: int
    rx_sysip_lkup_fail_pkt: int


@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active feature sdwan datapath fec global",
)
class ShowQfpSdwanFecGlobalParser(
    BaseParser[ShowQfpSdwanFecGlobalResult, "ShowQfpSdwanFecGlobalResultWithNulls"]
):
    """Parse QFP global SD-WAN FEC statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SDWAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpSdwanFecGlobalResult:
        """Read the global FEC information block."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect("FEC Global Info")
        lines.expect("-+")
        result = fields(lines.rows, ShowQfpSdwanFecGlobalResult)
        if not result:
            raise ValueError("Missing FEC global information")
        return result
