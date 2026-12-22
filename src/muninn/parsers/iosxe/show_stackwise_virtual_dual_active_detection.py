"""Parser for 'show stackwise-virtual dual-active-detection' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SwitchNumber
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_stackwise_virtual_dual_active_detection import (
        ShowStackwiseVirtualDualActiveDetectionResultWithNulls,
    )


class DadPortStatus(TypedDict):
    """Dual-active detection status for one interface."""

    status: str


class ShowStackwiseVirtualDualActiveDetectionResult(TypedDict):
    """Schema for 'show stackwise-virtual dual-active-detection' parsed output."""

    switches: NotRequired[dict[SwitchNumber, dict[InterfaceName, DadPortStatus]]]
    recovery_reload: NotRequired[dict[SwitchNumber, bool]]
    in_recovery: NotRequired[bool]


_RELOAD = re.compile(r"Recovery Reload for switch (\d+):\s*(Enabled|Disabled)", re.I)
_RECOVERY = re.compile(r"In dual-active recovery mode:\s*(Yes|No)", re.I)


def recovery_settings(output: str) -> tuple[dict[str, bool], bool | None]:
    """Read settings common to fast hello and PAgP detection."""
    reloads: dict[str, bool] = {}
    recovery = None
    for line in output.splitlines():
        if match := _RELOAD.fullmatch(line.strip()):
            reloads[match[1]] = match[2].lower() == "enabled"
        elif match := _RECOVERY.fullmatch(line.strip()):
            recovery = match[1].lower() == "yes"
    return reloads, recovery


_FULL = re.compile(
    r"^(?P<switch>\d+)\s+"
    r"(?P<port>\S+)\s+"
    r"(?P<status>\S+)\s*$",
)
_CONT = re.compile(r"^\s+(?P<port>\S+)\s+(?P<status>\S+)\s*$")

_HEADER = re.compile(
    r"^Switch\s+Dad\s+port",
    re.IGNORECASE,
)


def _dad_skip_line(stripped: str) -> bool:
    if not stripped or stripped.startswith("---"):
        return True
    return bool(_HEADER.match(stripped) or "Dual-Active-Detection" in stripped)


def _dad_append_full(
    m: re.Match[str],
    switches: dict[str, dict[str, DadPortStatus]],
) -> str:
    sw = m.group("switch")
    if sw not in switches:
        switches[sw] = {}
    port_name = canonical_interface_name(m.group("port"), os=OS.CISCO_IOSXE)
    switches[sw][port_name] = DadPortStatus(status=m.group("status").lower())
    return sw


def _dad_append_cont(
    m: re.Match[str],
    switches: dict[str, dict[str, DadPortStatus]],
    current_switch: str,
) -> None:
    port_name = canonical_interface_name(m.group("port"), os=OS.CISCO_IOSXE)
    switches[current_switch][port_name] = DadPortStatus(
        status=m.group("status").lower(),
    )


def _parse_dad_output(output: str) -> ShowStackwiseVirtualDualActiveDetectionResult:
    switches: dict[str, dict[str, DadPortStatus]] = {}
    current_switch: str | None = None
    table_seen = False

    for raw in output.splitlines():
        line = raw.rstrip()
        stripped = line.strip()
        table_seen = table_seen or bool(_HEADER.match(stripped))
        if _dad_skip_line(stripped):
            continue

        if m := _FULL.match(stripped):
            current_switch = _dad_append_full(m, switches)
            continue

        if current_switch is None:
            continue

        if m := _CONT.match(line):
            _dad_append_cont(m, switches, current_switch)

    reloads, recovery = recovery_settings(output)
    if not switches and not reloads and recovery is None:
        msg = "No dual-active-detection data found in output"
        raise ValueError(msg)

    result = ShowStackwiseVirtualDualActiveDetectionResult()
    if switches or table_seen:
        result["switches"] = switches
    if reloads:
        result["recovery_reload"] = reloads
    if recovery is not None:
        result["in_recovery"] = recovery
    return result


@register(OS.CISCO_IOSXE, "show stackwise-virtual dual-active-detection")
class ShowStackwiseVirtualDualActiveDetectionParser(
    BaseParser[
        ShowStackwiseVirtualDualActiveDetectionResult,
        "ShowStackwiseVirtualDualActiveDetectionResultWithNulls",
    ],
):
    """Parser for 'show stackwise-virtual dual-active-detection' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowStackwiseVirtualDualActiveDetectionResult:
        """Parse 'show stackwise-virtual dual-active-detection' output."""
        return _parse_dad_output(output)
