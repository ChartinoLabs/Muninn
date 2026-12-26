"""Parse IOS-XE CPP firewall session creation output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines, read_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_cpp_active_feature_firewall_session_create import (  # noqa: E501
        ShowPlatformHardwareCppActiveFeatureFirewallSessionCreateResultWithNulls,
    )


class ShowPlatformHardwareCppActiveFeatureFirewallSessionCreateResult(
    TypedDict, total=False
):
    """Session read count and return code."""

    sessions_read: int
    return_code: int


_LABELS = {"Number of sessions read": "sessions_read", "Return code": "return_code"}


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware cpp active feature firewall session create "
    r"(?P<context>\S+) (?P<count>\d+)",
    doc_template=(
        "show platform hardware cpp active feature firewall session create "
        "<context> <count>"
    ),
)
class ShowPlatformHardwareCppActiveFeatureFirewallSessionCreateParser(
    BaseParser[
        ShowPlatformHardwareCppActiveFeatureFirewallSessionCreateResult,
        "ShowPlatformHardwareCppActiveFeatureFirewallSessionCreateResultWithNulls",
    ]
):
    """Parse CPP firewall session counts and return codes."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareCppActiveFeatureFirewallSessionCreateResult:
        """Extract the reported values."""
        fields = read_fields(
            cli_lines(output), _LABELS, set(_LABELS.values()), strict=True
        )
        if not fields:
            raise ValueError("Missing session read result")
        return cast(
            ShowPlatformHardwareCppActiveFeatureFirewallSessionCreateResult, fields
        )
