"""Parse 'show ap image all' on Cisco AireOS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import (
    ApName,
    Field,
    cells,
    heading,
    lines,
    match,
    put,
    sections,
    settings,
    split_at,
    table,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_ap_image_all import (
        ShowApImageAllResultWithNulls,
    )


class ImageCounts(TypedDict, total=False):
    """AP counts at each download stage."""

    initiated: int
    downloading: int
    predownloading: int
    completed_predownloading: int
    not_supported: int
    failed_to_predownload: int


class Image(TypedDict, total=False):
    """Boot images and predownload progress."""

    primary_image: str
    backup_image: str
    predownload_status: str
    predownload_version: str
    next_retry_time: str
    retry_count: int
    flexconnect_predownload: str


class ShowApImageAllResult(TypedDict):
    """Image counts and image versions by AP name."""

    total_number_of_aps: NotRequired[int]
    number_of_aps: NotRequired[ImageCounts]
    aps: dict[ApName, Image]


_COLUMNS: tuple[Field, ...] = (
    "primary_image",
    "backup_image",
    "predownload_status",
    "predownload_version",
    "next_retry_time",
    ("retry_count", int),
    "flexconnect_predownload",
)
_HEADER = (
    "AP Name Primary Image Backup Image Status Version "
    "Next Retry Time Retry Count Predownload"
)
_ROW = r"(\S+)\s+(\S+)\s+(\S+)\s+(.+?)\s{2,}(\S+)\s+(.+?)\s{2,}(\S+)(?:\s+(.+))?"
_LABELS: dict[str, Field] = {
    "Initiated": ("initiated", int),
    "Downloading": ("downloading", int),
    "Predownloading": ("predownloading", int),
    "Completed predownloading": ("completed_predownloading", int),
    "Not Supported": ("not_supported", int),
    "Failed to Predownload": ("failed_to_predownload", int),
}


@register(OS.CISCO_AIREOS, "show ap image all")
class ShowApImageAllParser(
    BaseParser[ShowApImageAllResult, "ShowApImageAllResultWithNulls"]
):
    """Parse 'show ap image all'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowApImageAllResult:
        """Read predownload counts and each AP image row."""
        before, rows = split_at(lines(output), "Predownload Predownload Flexconnect")
        groups = sections(before, {"Number of APs"})
        result = settings(
            groups[""], {"Total number of APs": ("total_number_of_aps", int)}
        )
        if "Number of APs" in groups:
            result["number_of_aps"] = settings(groups["Number of APs"], _LABELS)
        aps: dict[str, Image] = {}
        if heading(rows[0]) != "Predownload Predownload Flexconnect":
            raise ValueError(rows[0])
        for row in table(
            rows[1:],
            _HEADER,
            wrap_names=True,
            empty=result.get("total_number_of_aps") == 0,
        ):
            entry = match(_ROW, row, divider=rows[2])
            put(
                aps,
                entry[1],
                cast(Image, cells(row, _COLUMNS, entry.groups()[1:])),
                row,
            )
        result["aps"] = aps
        return cast(ShowApImageAllResult, result)
