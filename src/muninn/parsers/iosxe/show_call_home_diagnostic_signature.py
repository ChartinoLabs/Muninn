"""Parse IOS-XE show call-home diagnostic-signature output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe.show_call_home import ProfileName, read_profiles
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_call_home_diagnostic_signature import (
        ShowCallHomeDiagnosticSignatureResultWithNulls,
    )


class ShowCallHomeDiagnosticSignatureResult(TypedDict):
    """Diagnostic signature settings and download table time zone."""

    diagnostic_signature: str
    profiles: NotRequired[dict[ProfileName, str]]
    downloading_urls: NotRequired[list[str]]
    environment_variable: NotRequired[str]
    last_update_timezone: NotRequired[str]


@register(OS.CISCO_IOSXE, "show call-home diagnostic-signature")
class ShowCallHomeDiagnosticSignatureParser(
    BaseParser[
        ShowCallHomeDiagnosticSignatureResult,
        "ShowCallHomeDiagnosticSignatureResultWithNulls",
    ]
):
    """Parse show call-home diagnostic-signature on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowCallHomeDiagnosticSignatureResult:
        """Read show call-home diagnostic-signature output."""
        lines = Lines(output, "show call-home diagnostic-signature")
        lines.expect("Current diagnostic-signature settings:")
        result = ShowCallHomeDiagnosticSignatureResult(
            diagnostic_signature=lines.expect(r"Diagnostic-signature:\s*(.+)")[1]
        )
        if profiles := read_profiles(lines):
            result["profiles"] = profiles
        if (
            urls := lines.value(r"Downloading\s+URL\(s\):\s*(.+)")
        ) and urls != "Not yet set up":
            result["downloading_urls"] = urls.split()
        if lines.take("Environment variable:"):
            if variable := lines.value(r"(?!Downloaded DSes:)(.+)"):
                if variable != "Not yet set up":
                    result["environment_variable"] = variable
        if lines.take("Downloaded DSes:"):
            lines.expect("Last Update")
            header = lines.expect(r"DS ID\s+DS Name\s+Revision\s+Status\s+\(([^)]+)\)")
            result["last_update_timezone"] = header[1]
            lines.expect(r"-+(?:\s+-+){4}")
        lines.finish()
        return result
