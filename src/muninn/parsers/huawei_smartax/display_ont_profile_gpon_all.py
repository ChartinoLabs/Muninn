"""Parse Huawei SmartAX display ont-lineprofile gpon all output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    counts,
    insert,
    lines,
    match,
    number,
    present,
    table,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_ont_profile_gpon_all import (
        DisplayOntProfileGponAllResultWithNulls,
    )

ProfileId = Annotated[str, SchemaDoc("GPON profile ID.")]


class Profile(TypedDict, total=False):
    """Profile name and binding count."""

    profile_name: str
    binding_times: int


class DisplayOntProfileGponAllResult(TypedDict):
    """GPON profiles by ID and printed total."""

    profiles: dict[ProfileId, Profile]
    total: NotRequired[int]


def _profile_rows(rows: list[str], start: int) -> list[str]:
    """Join a wrapped binding count only when aligned below its heading."""
    result: list[str] = []
    for row in rows:
        if result and not row[:start].strip() and row.strip().isdecimal():
            result[-1] = result[-1].ljust(start) + " " + row.strip()
        else:
            result.append(row)
    return result


@register(OS.HUAWEI_SMARTAX, "display ont-lineprofile gpon all")
@register(OS.HUAWEI_SMARTAX, "display ont-srvprofile gpon all")
class DisplayOntProfileGponAllParser(
    BaseParser[
        DisplayOntProfileGponAllResult, "DisplayOntProfileGponAllResultWithNulls"
    ]
):
    """Parse display ont-lineprofile gpon all."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> DisplayOntProfileGponAllResult:
        """Read the reported ont profile gpon all data."""
        rows = lines(output, aligned=True)
        total = match(r"Total:\s*(\S+)", rows.pop().strip())
        profiles: dict[str, Profile] = {}
        data = table(rows, "Profile-ID Profile-name Binding times")
        start = rows[0].index("Binding")
        for row in _profile_rows(data, start):
            if len(row) >= start and len(row[start:].split()) <= 1:
                key = match(r"(\d+)(?:\s+(.+))?", row[:start].strip())
                index, name, count = key[1], key[2] or "", row[start:].strip()
            else:
                found = match(r"(\d+)\s+(.+?)(?:\s+(\S+))?", row.strip())
                index, name, count = found.groups()
            profile = Profile()
            if present(name):
                profile["profile_name"] = name
            if count and present(count):
                profile["binding_times"] = number(count, row)
            insert(profiles, index, profile, row)
        return cast(
            DisplayOntProfileGponAllResult,
            dict(profiles=profiles, **counts(total[0], total=total[1])),
        )
