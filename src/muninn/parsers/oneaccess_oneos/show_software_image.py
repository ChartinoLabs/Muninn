"""Parse OneAccess OneOS 'show software-image' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import blocks, insert, labeled, lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_software_image import (
        ShowSoftwareImageResultWithNulls,
    )

BankName = Annotated[str, SchemaDoc("Software bank name.")]


class Image(TypedDict):
    """Image metadata."""

    software_version: NotRequired[str]
    creation_date: NotRequired[str]
    header_checksum: NotRequired[str]


class ShowSoftwareImageResult(TypedDict):
    """Software version and checksum by bank."""

    banks: dict[BankName, Image]


@register(OS.ONEACCESS_ONEOS, "show software-image")
class ShowSoftwareImageParser(
    BaseParser[ShowSoftwareImageResult, "ShowSoftwareImageResultWithNulls"]
):
    """Parse 'show software-image'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSoftwareImageResult:
        """Read software version and checksum by bank."""
        result = ShowSoftwareImageResult(banks={})
        for head, rows in blocks(lines(output, cls.command), r"-+ (.+) bank -+"):
            entry = labeled(
                rows,
                {
                    "Software version": "software_version",
                    "Creation date": "creation_date",
                    "Header checksum": "header_checksum",
                },
            )
            if not entry:
                raise ValueError(f"Missing image information: {head[0]}")
            insert(result["banks"], head[1], cast(Image, entry), head[0])
        return result
