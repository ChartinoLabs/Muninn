"""Parse IOS-XE FED Insight IP to security group tag mappings."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, insight_lines
from muninn.parsers.iosxe._fed_punt import column_row
from muninn.parsers.iosxe._fields import CELL, add, is_placeholder
from muninn.parsers.iosxe._security import IP_ADDRESS, NUMBER, Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_ip_sgt_mapping import (  # noqa: E501
        ShowFedInsightIpSgtMappingResultWithNulls,
    )

VrfId = Annotated[str, SchemaDoc("VRF ID.")]
Address = Annotated[str, SchemaDoc("IP address in the SGT map.")]
MaskLen = Annotated[str, SchemaDoc("Mask length in bits.")]


class Mapping(TypedDict):
    """Serial number, security group tag, and validity bit."""

    sno: NotRequired[int]
    sgt: NotRequired[int]
    valid: NotRequired[str]


Mappings = dict[VrfId, dict[Address, dict[MaskLen, Mapping]]]


class ShowFedInsightIpSgtMappingResult(TypedDict):
    """IP to security group tag mappings."""

    asic: str
    ip_version: str
    total_em_entries: NotRequired[int]
    total_lpm_entries: NotRequired[int]
    em: NotRequired[Mappings]
    lpm: NotRequired[Mappings]


def _mappings(lines: Lines, starts: tuple[int, ...]) -> Mappings:
    mappings: Mappings = {}
    while lines.rows and not lines.take("-+"):
        match = column_row(
            lines,
            rf"{NUMBER}\s+({IP_ADDRESS})\s+(\d+)\s+(\d+)\s+{NUMBER}\s+({CELL})",
            starts,
        )
        entry = Mapping()
        if match[1]:
            entry["sno"] = int(match[1])
        if match[5]:
            entry["sgt"] = int(match[5])
        if not is_placeholder(match[6]):
            entry["valid"] = match[6]
        addresses = mappings.setdefault(match[4], {})
        add(addresses.setdefault(match[2], {}), match[3], entry, match[0])
    return mappings


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"ipv4_sgt_mapping\((?P<devid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "ipv4_sgt_mapping(<devid>)",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"ipv6_sgt_mapping\((?P<devid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "ipv6_sgt_mapping(<devid>)",
)
class ShowFedInsightIpSgtMappingParser(
    BaseParser[
        ShowFedInsightIpSgtMappingResult, "ShowFedInsightIpSgtMappingResultWithNulls"
    ]
):
    """Parse FED Insight IP to security group tag mappings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightIpSgtMappingResult:
        """Read IP to security group tag mappings."""
        lines = insight_lines(output)
        title = lines.expect(r"-+ ASIC (\d+) IP(?:v6)? - SGT mapping -+")
        lines.take("EM - Exact Match")
        lines.take("LPM - Longest Prefix Match")
        em = lines.take(rf"Total (IPv[46])-SGT EM entries = {NUMBER}")
        lpm = lines.take(rf"Total (IPv[46])-SGT LPM entries = {NUMBER}")
        header = lines.expect(
            r"SNo\.\s+(IPv[46])-ADDRESS\s+MASKLEN\s+VRFID\s+SGT\s+VALID"
        )
        lines.expect("-+")
        starts = tuple(m.start() for m in re.finditer(r"\S+", header[0]) if m.start())
        result = ShowFedInsightIpSgtMappingResult(asic=title[1], ip_version=header[1])
        for total in (em, lpm):
            if total and total[1] != header[1]:
                raise ValueError(f"Inconsistent IP version: {total[0]}")
        if em and em[2]:
            result["total_em_entries"] = int(em[2])
        if lpm and lpm[2]:
            result["total_lpm_entries"] = int(lpm[2])
        exact = _mappings(lines, starts)
        prefixes = _mappings(lines, starts)
        if exact or result.get("total_em_entries") == 0:
            result["em"] = exact
        if prefixes or result.get("total_lpm_entries") == 0:
            result["lpm"] = prefixes
        lines.finish()
        if "em" not in result and "lpm" not in result:
            raise ValueError("Missing SGT mappings")
        return result
