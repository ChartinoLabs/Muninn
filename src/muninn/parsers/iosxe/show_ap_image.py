"""Parse show ap image on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER
from muninn.parsers.iosxe._fields import CELL, add, read_fields
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._wireless import (
    WORDS,
    ApName,
    aligned_row,
    fields,
    heading,
    read_count,
    table,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ap_image import ShowApImageResultWithNulls


class ImageCounts(TypedDict, total=False):
    """AP totals for each phase of the download."""

    initiated: int
    downloading: int
    predownloading: int
    completed_downloading: int
    completed_predownloading: int
    not_supported: int
    failed_to_predownload: int


class ApImage(TypedDict, total=False):
    """Current images and retry information."""

    primary_image: str
    backup_image: str
    predownload_status: str
    predownload_version: str
    next_retry_time: str
    retry_count: int
    method: str


class ShowApImageResult(TypedDict):
    """Download counts and individual AP image versions."""

    total_number_of_aps: NotRequired[int]
    number_of_aps: ImageCounts
    predownload_in_progress: NotRequired[str]
    aps: dict[ApName, ApImage]


_COUNTS = {
    "Initiated": "initiated",
    "Downloading": "downloading",
    "Predownloading": "predownloading",
    "Completed downloading": "completed_downloading",
    "Completed predownloading": "completed_predownloading",
    "Not Supported": "not_supported",
    "Failed to Predownload": "failed_to_predownload",
}
_HEADER = (
    "AP Name Primary Image Backup Image Predownload Status "
    "Predownload Version Next Retry Time Retry Count Method"
)
_ROW = (
    rf"(\S+)\s+(?P<primary_image>{CELL})\s+(?P<backup_image>{CELL})\s+"
    rf"(?P<predownload_status>{WORDS})\s+(?P<predownload_version>{CELL})\s+"
    rf"(?P<next_retry_time>{WORDS})\s+(?P<retry_count>{NUMBER})\s+(?P<method>{CELL})"
)


@register(OS.CISCO_IOSXE, "show ap image")
class ShowApImageParser(BaseParser[ShowApImageResult, "ShowApImageResultWithNulls"]):
    """Parse show ap image."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowApImageResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        total = read_count(lines, "Total number of APs")
        lines.expect("Number of APs")
        counts = []
        while lines.next_line and not lines.next_line.startswith(
            ("Predownload in progress", "AP Name")
        ):
            counts.append(lines.rows.popleft())
        values = read_fields(counts, _COUNTS, set(_COUNTS.values()), strict=True)
        result = ShowApImageResult(number_of_aps=cast(ImageCounts, values), aps={})
        if total is not None:
            result["total_number_of_aps"] = total
        if status := lines.value(r"Predownload in progress\s*:\s*(.+)"):
            result["predownload_in_progress"] = status
        columns = lines.next_line
        header = heading(lines, _HEADER)
        for line in table(lines, header, total):
            row = aligned_row(
                _ROW,
                line,
                columns,
                "Primary",
                "Backup",
                "Predownload Status",
                "Predownload Version",
                "Next Retry",
                "Retry Count",
                "Method",
                token_pattern=WORDS,
            )
            add(result["aps"], row[1], cast(ApImage, fields(row, "retry_count")), line)
        return result
