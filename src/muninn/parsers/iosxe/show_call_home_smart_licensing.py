"""Parse IOS-XE show call-home smart-licensing output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe.show_call_home import ProfileName, read_profiles
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_call_home_smart_licensing import (
        ShowCallHomeSmartLicensingResultWithNulls,
    )


class ShowCallHomeSmartLicensingResult(TypedDict):
    """Smart Licensing transport settings."""

    smart_license_messages: str
    profiles: NotRequired[dict[ProfileName, str]]
    destination_urls: NotRequired[list[str]]


@register(OS.CISCO_IOSXE, "show call-home smart-licensing")
class ShowCallHomeSmartLicensingParser(
    BaseParser[
        ShowCallHomeSmartLicensingResult, "ShowCallHomeSmartLicensingResultWithNulls"
    ]
):
    """Parse show call-home smart-licensing on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowCallHomeSmartLicensingResult:
        """Read show call-home smart-licensing output."""
        lines = Lines(output, "show call-home smart-licensing")
        lines.expect("Current smart-licensing transport settings:")
        result = ShowCallHomeSmartLicensingResult(
            smart_license_messages=lines.expect(r"Smart-license messages:\s*(.+)")[1]
        )
        if profiles := read_profiles(lines):
            result["profiles"] = profiles
        if (
            urls := lines.value(r"Destination\s+URL\(s\):\s*(.+)")
        ) and urls != "Not yet set up":
            result["destination_urls"] = urls.split()
        lines.finish()
        return result
