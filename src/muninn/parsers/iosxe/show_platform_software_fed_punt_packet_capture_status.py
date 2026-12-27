"""Parse IOS-XE punt packet capture status."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fed_punt import report
from ._fed_punt_capture import CaptureStatus, punt_status

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_punt_packet_capture_status import (  # noqa: E501
        ShowPlatformSoftwareFedPuntPacketCaptureStatusResultWithNulls,
    )


class ShowPlatformSoftwareFedPuntPacketCaptureStatusResult(TypedDict):
    """Punt capture settings and counters."""

    status: CaptureStatus


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) punt "
    r"packet-capture status",
    doc_template=(
        "show platform software fed switch <switch> punt packet-capture status"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) punt packet-capture status",
    doc_template="show platform software fed <mode> punt packet-capture status",
)
class ShowPlatformSoftwareFedPuntPacketCaptureStatusParser(
    BaseParser[
        ShowPlatformSoftwareFedPuntPacketCaptureStatusResult,
        "ShowPlatformSoftwareFedPuntPacketCaptureStatusResultWithNulls",
    ]
):
    """Parse punt packet capture status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedPuntPacketCaptureStatusResult:
        """Read punt packet capture status."""
        lines = report(output)
        status = punt_status(lines)
        lines.finish()
        return {"status": status}
