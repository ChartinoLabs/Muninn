"""Parse IOS-XE show zone-pair security output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._inspect import NUMBER, ZonePairName, counters
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_zone_pair_security import (
        ShowZonePairSecurityResultWithNulls,
    )


class ZonePairEntry(TypedDict):
    """Zone pair identifier, endpoints, and service policy status."""

    id: NotRequired[int]
    source_zone: str
    destination_zone: str
    service_policy_status: NotRequired[str]


class ShowZonePairSecurityResult(TypedDict):
    """Security zone pairs by name."""

    zone_pairs: dict[ZonePairName, ZonePairEntry]


@register(OS.CISCO_IOSXE, "show zone-pair security")
class ShowZonePairSecurityParser(
    BaseParser[ShowZonePairSecurityResult, "ShowZonePairSecurityResultWithNulls"]
):
    """Parse show zone-pair security."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowZonePairSecurityResult:
        """Read the CLI output."""
        body = command_body(output, "show zone-pair security")
        lines = Lines(re.sub(r"\n[ \t]*(?=Destination-Zone\s)", " ", body))
        pairs: dict[str, ZonePairEntry] = {}
        while lines.rows:
            row = lines.expect(rf"Zone-pair name\s+(\S+)(?:\s+({NUMBER}))?")
            identifier = row[2] or lines.expect(NUMBER)[0]
            if row[1] in pairs:
                raise ValueError(f"Duplicate zone pair: {row[0]}")
            zones = lines.expect(r"Source-Zone\s+(\S+)\s+Destination-Zone\s+(\S+)")
            pair = ZonePairEntry(
                source_zone=zones[1],
                destination_zone=zones[2],
                **counters(id=identifier),
            )
            if status := lines.value(r"service-policy\s+(.+)"):
                pair["service_policy_status"] = status
            pairs[row[1]] = pair
        if not pairs:
            raise ValueError("Missing zone pair")
        return {"zone_pairs": pairs}
