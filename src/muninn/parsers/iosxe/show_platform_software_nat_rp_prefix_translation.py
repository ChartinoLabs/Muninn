"""Parse IOS-XE NAT prefix translations."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import PLACEHOLDER
from ._fields import add, cli_lines
from ._l2vpn import match_columns
from ._security import Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_nat_rp_prefix_translation import (
        ShowPlatformSoftwareNatRpPrefixTranslationResultWithNulls,
    )


TranslationId = Annotated[str, SchemaDoc("Prefix translation ID.")]


class Translation(TypedDict, total=False):
    """Input and output prefixes of a translation."""

    in_prefix: str
    out_prefix: str


class ShowPlatformSoftwareNatRpPrefixTranslationResult(TypedDict):
    """NAT type and translations by ID."""

    nat_type: str
    translations: dict[TranslationId, Translation]


_PREFIX = rf"(?:[\da-fA-F:.]+/\d+|{PLACEHOLDER})"


@register(
    OS.CISCO_IOSXE,
    r"show platform software (?P<nat_type>[^\s|]+) rp "
    r"(?P<rp_location>[^\s|]+) prefix-translation",
    doc_template="show platform software <nat-type> rp <rp-location> "
    "prefix-translation",
)
class ShowPlatformSoftwareNatRpPrefixTranslationParser(
    BaseParser[
        ShowPlatformSoftwareNatRpPrefixTranslationResult,
        "ShowPlatformSoftwareNatRpPrefixTranslationResultWithNulls",
    ]
):
    """Parse NAT prefix translations."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareNatRpPrefixTranslationResult:
        """Read NAT prefix translations."""
        lines = Lines.from_rows(cli_lines(output))
        kind = lines.expect(r"(\S+) Prefix Translations:")
        heading = lines.expect(r"Id\s+InPrefix\s+OutPrefix")
        lines.expect("-+")
        result = ShowPlatformSoftwareNatRpPrefixTranslationResult(
            nat_type=kind[1], translations={}
        )
        starts = [0, heading[0].index("InPrefix"), heading[0].index("OutPrefix")]
        pattern = re.compile(rf"(\d+)\s+({_PREFIX})\s+({_PREFIX})")
        for line in lines.rows:
            row = match_columns(pattern, line, starts)
            entry = Translation()
            if has_value(row[2]):
                entry["in_prefix"] = row[2]
            if has_value(row[3]):
                entry["out_prefix"] = row[3]
            add(result["translations"], row[1], entry, row[0])
        if not result["translations"]:
            raise ValueError("Missing prefix translations")
        return result
