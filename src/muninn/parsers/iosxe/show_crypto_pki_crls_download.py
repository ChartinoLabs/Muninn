"""Parse IOS-XE show crypto pki crls download output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_pki_crls_download import (
        ShowCryptoPkiCrlsDownloadResultWithNulls,
    )


class ShowCryptoPkiCrlsDownloadResult(TypedDict):
    """Trustpoints, scheduled downloads, and retry settings."""

    trustpoints: list[str]
    static_time_download_entries: NotRequired[list[str]]
    prepublish_time_minutes: NotRequired[int]
    maximum_retry_attempts: NotRequired[int]
    retry_time_interval_minutes: NotRequired[int]


@register(OS.CISCO_IOSXE, "show crypto pki crls download")
class ShowCryptoPkiCrlsDownloadParser(
    BaseParser[
        ShowCryptoPkiCrlsDownloadResult, "ShowCryptoPkiCrlsDownloadResultWithNulls"
    ]
):
    """Parse show crypto pki crls download."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoPkiCrlsDownloadResult:
        """Read show crypto pki crls download output."""
        lines = Lines(command_body(output, "show crypto pki crls download"))
        lines.expect(r"CRL download for trustpoints\s*:")
        names = []
        while row := lines.take(r"\S+"):
            if has_value(row[0]):
                names.append(row[0])
        result = ShowCryptoPkiCrlsDownloadResult(trustpoints=names)
        if lines.take("CRL static time download entries"):
            entries = []
            while row := lines.take(r"\S+\s+\d+:\d+"):
                entries.append(row[0])
            result["static_time_download_entries"] = entries
        if (
            time := lines.number(r"CRL prepublish time\s*:\s*(.+?) minutes")
        ) is not None:
            result["prepublish_time_minutes"] = time
        if (
            attempts := lines.number(r"CRL maximum retry attempts\s*:\s*(.+)")
        ) is not None:
            result["maximum_retry_attempts"] = attempts
        if (
            interval := lines.number(r"CRL retry time interval\s*:\s*(.+?) minutes")
        ) is not None:
            result["retry_time_interval_minutes"] = interval
        lines.finish()
        return result
