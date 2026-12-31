"""Parse 'show rf-profile summary' on Cisco AireOS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import (
    Field,
    cells,
    lines,
    match,
    put,
    settings,
    split_at,
    table,
    yes_no,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_rf_profile_summary import (
        ShowRfProfileSummaryResultWithNulls,
    )


ProfileName = Annotated[str, SchemaDoc("RF profile name.")]


class Profile(TypedDict, total=False):
    """Radio band and RF policy."""

    band_ghz: float
    description: str
    dot11n_client_only: str
    applied: bool


class ShowRfProfileSummaryResult(TypedDict):
    """RF profiles and out-of-box settings."""

    number_of_rf_profiles: NotRequired[int]
    out_of_box_state: NotRequired[str]
    out_of_box_persistence: NotRequired[str]
    rf_profiles: dict[ProfileName, Profile]


_LABELS: dict[str, Field] = {
    "Number of RF Profiles": ("number_of_rf_profiles", int),
    "Out Of Box State": "out_of_box_state",
    "Out Of Box Persistence": "out_of_box_persistence",
}
_ROW = r"(.+?)\s+(?:(\d+(?:\.\d+)?) GHz|--?|N/A)\s+(?:(.+?)\s+)?(\S+)\s+(\S+)"


@register(OS.CISCO_AIREOS, "show rf-profile summary")
class ShowRfProfileSummaryParser(
    BaseParser[ShowRfProfileSummaryResult, "ShowRfProfileSummaryResultWithNulls"]
):
    """Parse 'show rf-profile summary'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowRfProfileSummaryResult:
        """Read profile bands, descriptions, and application flags."""
        before, rows = split_at(lines(output), "RF Profile Name")
        result = settings(before, _LABELS)
        profiles: dict[str, Profile] = {}
        for row in table(
            rows,
            "RF Profile Name Band Description 11n-client-only Applied",
            wrap_names=True,
            empty=result.get("number_of_rf_profiles") == 0,
        ):
            entry = match(_ROW, row, divider=rows[1])
            fields = cells(
                row,
                (
                    ("band_ghz", float),
                    "description",
                    "dot11n_client_only",
                    ("applied", yes_no),
                ),
                entry.groups()[1:],
            )
            put(profiles, entry[1], cast(Profile, fields), row)
        result["rf_profiles"] = profiles
        return cast(ShowRfProfileSummaryResult, result)
