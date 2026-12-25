"""Parser for 'show service sdp' on Nokia SR OS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nokia_sros._tables import (
    MtuFields,
    add_entry,
    counted_rows,
    reported,
    set_mtus,
    table_columns,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nokia_sros.show_service_sdp import ShowServiceSdpResultWithNulls


SdpId = Annotated[str, SchemaDoc("Service destination point ID.")]


class SdpEntry(MtuFields):
    """Service destination point attributes."""

    far_end: NotRequired[str]
    admin_state: str
    oper_state: str
    delivery: str
    lsp: NotRequired[str]
    signaling: str


class ShowServiceSdpResult(TypedDict):
    """Service destination points and the reported count."""

    sdps: dict[SdpId, SdpEntry]
    number_of_sdps: int


def _parse_sdp(line: str) -> tuple[str, SdpEntry]:
    sdp, adm_mtu, opr_mtu, far_end, admin, oper, delivery, lsp, sig = table_columns(
        line, (0, 7, 15, 23, 40, 45, 57, 65, 71), gap=3
    )
    if not sdp.isdecimal() or not all((admin, oper, delivery, sig)):
        raise ValueError(f"Invalid SDP row: {line}")
    entry = SdpEntry(
        admin_state=admin, oper_state=oper, delivery=delivery, signaling=sig
    )
    set_mtus(entry, adm_mtu, opr_mtu, line)
    if reported(far_end):
        entry["far_end"] = far_end
    if reported(lsp):
        entry["lsp"] = lsp
    return sdp, entry


@register(OS.NOKIA_SROS, "show service sdp")
class ShowServiceSdpParser(
    BaseParser[ShowServiceSdpResult, "ShowServiceSdpResultWithNulls"]
):
    """Parse service destination points, including rows without a far end."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS, ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowServiceSdpResult:
        """Parse 'show service sdp' output."""
        rows, count = counted_rows(
            output,
            "Number of SDPs",
            "Services: Service Destination Points",
            "SdpId AdmMTU OprMTU Far End Adm Opr Del LSP Sig",
            "Legend: R = RSVP, L = LDP, B = BGP, M = MPLS-TP, n/a = Not Applicable",
            "I = SR-ISIS, O = SR-OSPF, T = SR-TE, F = FPE",
        )
        sdps: dict[str, SdpEntry] = {}
        for line in rows:
            sdp, entry = _parse_sdp(line)
            add_entry(sdps, sdp, entry, line)
        return {"sdps": sdps, "number_of_sdps": count}
