"""Parse IOS-XE 'show avc sd-service info summary' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines, named_blocks, read_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_avc_sd_service_info_summary import (
        AvcSummaryResultWithNulls,
    )


class Controller(TypedDict, total=False):
    """SD-AVC controller and connection details."""

    type: str
    ip: str
    status: str
    last_connection: str


class AvcSummaryResult(TypedDict):
    """Service status and the reported active and standby controllers."""

    status: NotRequired[str]
    device_id: NotRequired[str]
    device_segment_name: NotRequired[str]
    device_address: NotRequired[str]
    device_os_version: NotRequired[str]
    device_type: NotRequired[str]
    controller_address_configured: NotRequired[bool]
    active_controller: NotRequired[Controller]
    standby_controller: NotRequired[Controller]


_DEVICE = {
    "Status": "status",
    "Device ID": "device_id",
    "Device segment name": "device_segment_name",
    "Device address": "device_address",
    "Device OS version": "device_os_version",
    "Device type": "device_type",
}
_CONTROLLER = {
    "Type": "type",
    "IP": "ip",
    "Status": "status",
    "Last connection": "last_connection",
}
_HEADING = re.compile(r"(Active|Standby) controller:")


@register(OS.CISCO_IOSXE, "show avc sd-service info summary")
class ShowAvcSdServiceInfoSummaryParser(
    BaseParser[AvcSummaryResult, "AvcSummaryResultWithNulls"]
):
    """Parse SD-AVC service and controller status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.QOS})

    @classmethod
    def parse(cls, output: str) -> AvcSummaryResult:
        """Separate the service status from each controller's status."""
        lines = cli_lines(output)
        split = next(
            (i for i, line in enumerate(lines) if _HEADING.fullmatch(line)), len(lines)
        )
        device = lines[:split]
        unconfigured = bool(
            device and device[-1] == "Controller address isn't configured"
        )
        if unconfigured:
            device.pop()
        result = cast(
            AvcSummaryResult, read_fields(device, _DEVICE, set(), strict=True)
        )
        if unconfigured:
            result["controller_address_configured"] = False
        if split < len(lines):
            for name, body in named_blocks(lines[split:], _HEADING).items():
                entry = cast(
                    Controller, read_fields(body, _CONTROLLER, set(), strict=True)
                )
                if name == "Active":
                    result["active_controller"] = entry
                else:
                    result["standby_controller"] = entry
        if not result:
            raise ValueError("Missing SD-AVC data")
        return result
