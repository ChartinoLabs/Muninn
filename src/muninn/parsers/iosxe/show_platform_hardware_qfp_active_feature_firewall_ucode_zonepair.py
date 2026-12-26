"""Parse IOS-XE QFP firewall ucode zonepair output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._inspect import NUMBER, ZonePairName, counters
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_firewall_ucode_zonepair import (  # noqa: E501
        QfpFirewallUcodeZonePairResultWithNulls,
    )

FlagName = Annotated[str, SchemaDoc("Decoded zone pair flag name.")]


class ZonePair(TypedDict):
    """Zone pair key, flags, and TCAM data."""

    id: NotRequired[int]
    source_zone_id: NotRequired[int]
    destination_zone_id: NotRequired[int]
    flag: NotRequired[str]
    flags: NotRequired[dict[FlagName, str]]
    tcam_region: NotRequired[str]
    tcam_cmd: NotRequired[str]


class QfpFirewallUcodeZonePairResult(TypedDict):
    """Microcode zone pairs by name."""

    zone_pairs: dict[ZonePairName, ZonePair]


@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active feature firewall ucode zonepair "
    r"(?P<source_zone>[^\s|]+) (?P<destination_zone>[^\s|]+)",
    doc_template="show platform hardware qfp active feature firewall ucode zonepair "
    "<source-zone> <destination-zone>",
)
class ShowQfpFirewallUcodeZonePairParser(
    BaseParser[
        QfpFirewallUcodeZonePairResult, "QfpFirewallUcodeZonePairResultWithNulls"
    ]
):
    """Parse QFP firewall ucode zonepair output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> QfpFirewallUcodeZonePairResult:
        """Read the CLI output."""
        output = re.sub(r"(\bzp:\([^\n]+\))\s*\n\s*(?=key\()", r"\1 ", output)
        lines = Lines(
            output,
            "show platform hardware qfp active feature "
            r"firewall ucode zonepair \S+ \S+",
        )
        pairs: dict[str, ZonePair] = {}
        while lines.rows:
            row = lines.expect(
                rf"zp:\(({NUMBER}) (\S+)\) key\(({NUMBER})->({NUMBER})\)"
            )
            pair = ZonePair(
                **counters(id=row[1], source_zone_id=row[3], destination_zone_id=row[4])
            )
            if flag := lines.value(r"flag:\s*(\S+)"):
                pair["flag"] = flag
            while item := lines.take(r"(.+?)\s+\((0x[\da-fA-F]+)\)"):
                add(pair.setdefault("flags", {}), item[1], item[2], item[0])
            if tcam := lines.take(r"tcam region:\s*(\S+)\s+tcam cmd:\s*(\S+)"):
                if has_value(tcam[1]):
                    pair["tcam_region"] = tcam[1]
                if has_value(tcam[2]):
                    pair["tcam_cmd"] = tcam[2]
            add(pairs, row[2], pair, row[0])
        return {"zone_pairs": pairs}
