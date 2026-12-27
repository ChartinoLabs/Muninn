"""Parse IOS-XE FED transceiver link status."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines, labeled_fields
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_xcvr_link_status import (
        ShowPlatformSoftwareFedXcvrLinkStatusResultWithNulls,
    )


class ShowPlatformSoftwareFedXcvrLinkStatusResult(TypedDict, total=False):
    """Reported state and reset count."""

    link_state: str
    link_resets_count_on_port: int


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) xcvr lpn "
    r"(?P<lpn_value>[^\s|]+) link_status",
    doc_template=(
        "show platform software fed switch <switch> xcvr lpn <lpn-value> link_status"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) xcvr lpn "
    r"(?P<lpn_value>[^\s|]+) link_status",
    doc_template="show platform software fed <mode> xcvr lpn <lpn-value> link_status",
)
class ShowPlatformSoftwareFedXcvrLinkStatusParser(
    BaseParser[
        ShowPlatformSoftwareFedXcvrLinkStatusResult,
        "ShowPlatformSoftwareFedXcvrLinkStatusResultWithNulls",
    ]
):
    """Read FED transceiver link status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedXcvrLinkStatusResult:
        """Parse transceiver link status."""
        rows = cli_lines(output)
        if len(rows) < 2 or rows[0] != "XCVR Link Status :":
            raise ValueError(f"Missing link status: {rows}")
        labels = {
            "link state": "link_state",
            "Link Resets Count on port": "link_resets_count_on_port",
        }
        fields = labeled_fields(rows[1:], labels, {"link_resets_count_on_port"})
        return cast(ShowPlatformSoftwareFedXcvrLinkStatusResult, fields)
