"""Parse show wireless ewc-ap predownload status on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wireless_ewc_ap_predownload_status import (
        ShowWirelessEwcApPredownloadStatusResultWithNulls,
    )


class Predownload(TypedDict):
    """Status and error when present in the predownload report."""

    status: NotRequired[str]
    error: NotRequired[str]


class ShowWirelessEwcApPredownloadStatusResult(TypedDict):
    """Embedded wireless controller predownload report."""

    predownload: Predownload


@register(OS.CISCO_IOSXE, "show wireless ewc-ap predownload status")
class ShowWirelessEwcApPredownloadStatusParser(
    BaseParser[
        ShowWirelessEwcApPredownloadStatusResult,
        "ShowWirelessEwcApPredownloadStatusResultWithNulls",
    ]
):
    """Parse show wireless ewc-ap predownload status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowWirelessEwcApPredownloadStatusResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        report = Predownload()
        if status := lines.value(r"Predownload Status:\s*(.+)"):
            report["status"] = status
        if error := lines.value(r"Predownload Error:\s*(.+)"):
            report["error"] = error
        lines.finish()
        return ShowWirelessEwcApPredownloadStatusResult(predownload=report)
