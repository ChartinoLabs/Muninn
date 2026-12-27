"""Parse IOS-XE FNF profiles."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_punt import report, table, values
from ._fields import add

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_fnf_profiles_dump import (
        ShowPlatformSoftwareFedFnfProfilesDumpResultWithNulls,
    )

ProfileId = Annotated[str, SchemaDoc("Hexadecimal profile ID.")]


class Profile(TypedDict, total=False):
    """FNF record, timeouts, and cache settings."""

    record_size: int
    ref: int
    timeout_a: int
    timeout_i: int
    timeout_u: int
    wdavc_fnf_max_cache_size: int
    type: str
    wdavc_remote_monitoring_remote_caching: str


class ShowPlatformSoftwareFedFnfProfilesDumpResult(TypedDict):
    """FNF profiles by ID."""

    profiles: dict[ProfileId, Profile]


_PROFILE = (
    r"ProfileID\(([\da-fA-F]+)\) record_sz\((?P<record_size>[^)]+)\) "
    r"ref\((?P<ref>[^)]+)\) timeout a\((?P<timeout_a>[^)]+)\) "
    r"i\((?P<timeout_i>[^)]+)\) u\((?P<timeout_u>[^)]+)\) type\((?P<type>[^)]+)\) "
    r"wdavc_fnf_max_cache_size\((?P<wdavc_fnf_max_cache_size>[^)]+)\) "
    r"wdavc_remote_monitoring_remote_caching\("
    r"(?P<wdavc_remote_monitoring_remote_caching>[^)]+)\)"
)


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) fnf profiles-dump",
    doc_template="show platform software fed switch <switch> fnf profiles-dump",
)
class ShowPlatformSoftwareFedFnfProfilesDumpParser(
    BaseParser[
        ShowPlatformSoftwareFedFnfProfilesDumpResult,
        "ShowPlatformSoftwareFedFnfProfilesDumpResultWithNulls",
    ]
):
    """Parse FNF profiles."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedFnfProfilesDumpResult:
        """Read FNF profiles."""
        lines = report(output)
        lines.expect("Profiles:")
        result = ShowPlatformSoftwareFedFnfProfilesDumpResult(profiles={})
        for row in table(lines, _PROFILE):
            entry = values(
                row,
                "record_size",
                "ref",
                "timeout_a",
                "timeout_i",
                "timeout_u",
                "wdavc_fnf_max_cache_size",
            )
            add(result["profiles"], row[1], cast(Profile, entry), row[0])
        return result
