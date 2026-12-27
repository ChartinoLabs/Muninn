"""Parse IOS-XE FNF profile maps."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_punt import HEX, report, table, values
from ._fields import add

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_fnf_profile_maps_dump import (
        ShowPlatformSoftwareFedFnfProfileMapsDumpResultWithNulls,
    )

MapHandle = Annotated[str, SchemaDoc("Profile map handle.")]
ProfileId = Annotated[str, SchemaDoc("Profile ID.")]


class ProfileMap(TypedDict, total=False):
    """Interface and flow mask handles."""

    iif_id: str
    fmask_hdl_ingress: str
    fmask_hdl_egress: str


class ShowPlatformSoftwareFedFnfProfileMapsDumpResult(TypedDict):
    """Profile maps by handle and profile ID."""

    profile_maps: dict[MapHandle, dict[ProfileId, ProfileMap]]


_MAP = (
    rf"profile map \(({HEX}):(\d+)\) iif_id\((?P<iif_id>[^)]+)\)"
    r" fmask_hdl_ingress\((?P<fmask_hdl_ingress>[^)]+)\)"
    r" fmask_hdl_egress\((?P<fmask_hdl_egress>[^)]+)\)"
)


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) fnf profile-maps-dump",
    doc_template="show platform software fed switch <switch> fnf profile-maps-dump",
)
class ShowPlatformSoftwareFedFnfProfileMapsDumpParser(
    BaseParser[
        ShowPlatformSoftwareFedFnfProfileMapsDumpResult,
        "ShowPlatformSoftwareFedFnfProfileMapsDumpResultWithNulls",
    ]
):
    """Parse FNF profile maps."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedFnfProfileMapsDumpResult:
        """Read FNF profile maps."""
        lines = report(output)
        lines.expect("Profile Maps:")
        result = ShowPlatformSoftwareFedFnfProfileMapsDumpResult(profile_maps={})
        for row in table(lines, _MAP):
            add(
                result["profile_maps"].setdefault(row[1], {}),
                row[2],
                cast(ProfileMap, values(row)),
                row[0],
            )
        return result
