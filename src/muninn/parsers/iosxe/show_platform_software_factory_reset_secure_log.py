"""Parse IOS-XE factory reset sanitization reports."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines, is_placeholder, labeled_fields
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_factory_reset_secure_log import (
        ShowFactoryResetSecureLogResultWithNulls,
    )

Medium = Annotated[str, SchemaDoc("Storage medium.")]


class Sanitization(TypedDict, total=False):
    """Storage identifiers and sanitization outcome."""

    mid: str
    pnm: str
    sn: str
    mnm: str
    status: str
    nist: str


class ShowFactoryResetSecureLogResult(TypedDict):
    """Platform, timestamps, and sanitization results."""

    platform: str
    start: str
    end: str
    media: dict[Medium, Sanitization]


_LABELS = {k: k.lower() for k in ("MID", "PNM", "SN", "MNM", "Status", "NIST")}


@register(OS.CISCO_IOSXE, "show platform software factory-reset secure log")
class ShowFactoryResetSecureLogParser(
    BaseParser[
        ShowFactoryResetSecureLogResult, "ShowFactoryResetSecureLogResultWithNulls"
    ]
):
    """Parse factory reset sanitization reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFactoryResetSecureLogResult:
        """Read factory reset sanitization reports."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect("Factory reset log:")
        platform = lines.expect(r"#(.+?) DATA SANITIZATION REPORT#")[1]
        start = lines.expect(r"START\s*:\s*(.+)")[1]
        end = lines.expect(r"END\s*:\s*(.+)")[1]
        result = ShowFactoryResetSecureLogResult(
            platform=platform, start=start, end=end, media={}
        )
        for header, body in blocks(list(lines.rows), r"-(\S+)-"):
            if not body:
                raise ValueError(f"Missing sanitization fields: {header[0]}")
            fields = labeled_fields(body, _LABELS)
            media = cast(
                Sanitization,
                {
                    k: str(v).strip("'")
                    for k, v in fields.items()
                    if not is_placeholder(str(v).strip("'"))
                },
            )
            add(result["media"], header[1], media, header[0])
        if not result["media"]:
            raise ValueError("Missing sanitization results")
        return result
