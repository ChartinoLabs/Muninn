"""Parse Ruckus FastIron 'show media validation' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.ruckus_fastiron._fastiron import (
    fields,
    flag,
    insert,
    lines,
    match_row,
    port,
    take,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ruckus_fastiron.show_media_validation import (
        ShowMediaValidationResultWithNulls,
    )


class Media(TypedDict, total=False):
    """Support status, vendor, and media type."""

    supported: bool
    vendor: str
    type: str


class ShowMediaValidationResult(TypedDict):
    """Media validation by port."""

    ports: dict[InterfaceName, Media]


@register(OS.RUCKUS_FASTIRON, "show media validation")
class ShowMediaValidationParser(
    BaseParser[ShowMediaValidationResult, "ShowMediaValidationResultWithNulls"]
):
    """Parse 'show media validation'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMediaValidationResult:
        """Parse the output of 'show media validation'."""
        rows = lines(output, cls.command)
        heading = take(rows, r"Port\s+Supported\s+Vendor\s+Type")
        take(rows, r"-{3,}")
        ports: dict[str, Media] = {}
        for row in rows:
            prefix, kind = match_row(r"(.+?)Type\s*:\s*(.*)", row).groups()
            start = heading[0].index("Vendor")
            if not prefix[heading[0].index("Supported") : start].strip():
                name, supported, vendor = (
                    prefix[:start].strip(),
                    "",
                    prefix[start:].strip(),
                )
            else:
                name, supported, vendor = match_row(
                    r"(\S+)\s+(\S+)\s*(.*)", prefix
                ).groups()
            entry = cast(Media, fields(row, "vendor type", (vendor.strip(), kind)))
            if populated(supported):
                entry["supported"] = flag(supported, row)
            insert(ports, port(name, row), entry, row)
        if not ports:
            raise ValueError("Missing media rows")
        return {"ports": ports}
