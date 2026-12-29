"""Parse Aruba AOS-CX 'show ntp associations' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.aruba_aoscx._aoscx_fields import cells, insert, lines, table
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_aoscx.show_ntp_associations import (
        ShowNtpAssociationsResultWithNulls,
    )


AssociationId = Annotated[str, SchemaDoc("NTP association ID.")]


class Association(TypedDict, total=False):
    """Selection marker, peer addresses, and polling data."""

    marker: str
    name: str
    remote: str
    ref_id: str
    stratum: int
    last: int | str
    poll: int
    reach: str


class ShowNtpAssociationsResult(TypedDict):
    """NTP associations keyed by ID."""

    associations: dict[AssociationId, Association]


_HEADER = "ID NAME REMOTE REF-ID ST LAST POLL REACH"
_ROW = re.compile(
    r"([^\d\s]?)\s*(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)"
)


@register(OS.ARUBA_AOSCX, "show ntp associations")
class ShowNtpAssociationsParser(
    BaseParser[ShowNtpAssociationsResult, "ShowNtpAssociationsResultWithNulls"]
):
    """Parse 'show ntp associations'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowNtpAssociationsResult:
        """Read the NTP selection markers and association details."""
        result = ShowNtpAssociationsResult(associations={})
        # A long association name can leave the address and counters on the next line.
        output = re.sub(
            r"(?m)^([^\d\s]?[ \t]*\d+[ \t]+\S+)[ \t]*\r?\n[ \t]+", r"\1 ", output
        )
        for row in table(lines(output, cls.command), _HEADER):
            match = _ROW.fullmatch(row)
            if not match:
                raise ValueError(f"Invalid NTP association: {row}")
            keys = ("name", "remote", "ref_id", "stratum", "last", "poll", "reach")
            entry = cells(row, keys, match.groups()[2:], numbers=("stratum", "poll"))
            # A minus sign is an NTP selection marker.
            if match[1]:
                entry["marker"] = match[1]
            if match[7].isdecimal():
                entry["last"] = int(match[7])
            insert(result["associations"], match[2], cast(Association, entry), row)
        return result
