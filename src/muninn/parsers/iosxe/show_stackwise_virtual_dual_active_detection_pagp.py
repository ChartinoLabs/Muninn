"""Parse StackWise Virtual enhanced PAgP dual-active detection on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe.show_stackwise_virtual_dual_active_detection import (
    recovery_settings,
)
from muninn.registry import register
from muninn.schema import LocalInterface, SchemaDoc, SwitchNumber
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_stackwise_virtual_dual_active_detection_pagp import (
        ShowStackwiseVirtualDualActiveDetectionPagpResultWithNulls,
    )

ChannelGroup = Annotated[str, SchemaDoc("EtherChannel group number.")]


class PagpPartner(TypedDict):
    """One local member and its advertised partner."""

    detect_capable: bool
    partner_name: NotRequired[str]
    partner_port: NotRequired[str]
    partner_version: NotRequired[str]


class ShowStackwiseVirtualDualActiveDetectionPagpResult(TypedDict):
    """Detection settings and members by configured group and local port."""

    enabled: bool
    in_recovery: NotRequired[bool]
    recovery_reload: NotRequired[dict[SwitchNumber, bool]]
    channel_groups: NotRequired[dict[ChannelGroup, dict[LocalInterface, PagpPartner]]]


_ENABLED = re.compile(r"Pagp dual-active detection enabled:\s*(Yes|No)", re.I)
_GROUP = re.compile(r"Channel group\s+(\d+)", re.I)
_MEMBER = re.compile(
    r"(?P<port>\S+)\s+(?P<capable>Yes|No)"
    r"(?:\s+(?P<name>\S+)\s+(?P<remote>\S+)\s+(?P<version>\S+))?",
    re.I,
)


def _partner(row: re.Match[str]) -> PagpPartner:
    entry = PagpPartner(detect_capable=row["capable"].lower() == "yes")
    if row["name"]:
        entry["partner_name"] = row["name"]
        entry["partner_port"] = canonical_interface_name(
            row["remote"], os=OS.CISCO_IOSXE
        )
        entry["partner_version"] = row["version"]
    return entry


@register(OS.CISCO_IOSXE, "show stackwise-virtual dual-active-detection pagp")
class ShowStackwiseVirtualDualActiveDetectionPagpParser(
    BaseParser[
        ShowStackwiseVirtualDualActiveDetectionPagpResult,
        "ShowStackwiseVirtualDualActiveDetectionPagpResultWithNulls",
    ]
):
    """Parse PAgP status and channel-group tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowStackwiseVirtualDualActiveDetectionPagpResult:
        """Parse one table per trusted channel group."""
        enabled = None
        groups: dict[str, dict[str, PagpPartner]] = {}
        members = None
        for raw in output.splitlines():
            line = raw.strip()
            if match := _ENABLED.fullmatch(line):
                enabled = match[1].lower() == "yes"
            elif match := _GROUP.fullmatch(line):
                members = groups.setdefault(match[1], {})
            elif members is not None and (row := _MEMBER.fullmatch(line)):
                local = canonical_interface_name(row["port"], os=OS.CISCO_IOSXE)
                members[local] = _partner(row)

        if enabled is None:
            raise ValueError("No PAgP dual-active detection status")
        result = ShowStackwiseVirtualDualActiveDetectionPagpResult(enabled=enabled)
        if groups:
            result["channel_groups"] = groups
        reloads, recovery = recovery_settings(output)
        if reloads:
            result["recovery_reload"] = reloads
        if recovery is not None:
            result["in_recovery"] = recovery
        return result
