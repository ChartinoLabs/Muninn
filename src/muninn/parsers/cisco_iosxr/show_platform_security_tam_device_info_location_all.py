"""Parse IOS-XR show platform security tam device-info location all."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import NodeLocation
from muninn.tags import ParserTag

from ._cli_lines import Lines, check_new, fields, without_prompt

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_platform_security_tam_device_info_location_all import (  # noqa: E501
        ShowPlatformSecurityTamDeviceInfoLocationAllResultWithNulls,
    )


class TamDevice(TypedDict, total=False):
    """Trust anchor identification and software versions."""

    device_type: str
    device_pid: str
    device_serial_number: str
    device_firmware_version: str
    server_version: str
    server_package_version: str
    client_package_version: str


ShowPlatformSecurityTamDeviceInfoLocationAllResult = dict[NodeLocation, TamDevice]

_DEVICE_FIELDS = (
    r"Device Type\s*-\s+(?P<device_type>.+)",
    r"Device PID\s*-\s+(?P<device_pid>\S+)",
    r"Device Serial Number\s*-\s+(?P<device_serial_number>\S+)",
    r"Device Firmware Version\s*-\s+(?P<device_firmware_version>\S+)",
    r"Server Version\s*-\s+(?P<server_version>\S+)",
    r"Server Package Version\s*-\s+(?P<server_package_version>\S+)",
    r"Client Package Version\s*-\s+(?P<client_package_version>\S+)",
)


@register(OS.CISCO_IOSXR, "show platform security tam device-info location all")
class ShowPlatformSecurityTamDeviceInfoLocationAllParser(
    BaseParser[
        ShowPlatformSecurityTamDeviceInfoLocationAllResult,
        "ShowPlatformSecurityTamDeviceInfoLocationAllResultWithNulls",
    ]
):
    """Parse show platform security tam device-info location all."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSecurityTamDeviceInfoLocationAllResult:
        """Read show platform security tam device-info location all output."""
        lines = Lines(without_prompt(output))
        nodes: ShowPlatformSecurityTamDeviceInfoLocationAllResult = {}
        while lines.line:
            lines.require(r"-+")
            node = lines.require(r"Node\s+-\s+(\S+)")
            check_new(nodes, node[1], node[0])
            lines.require(r"-+")
            entry = TamDevice()
            while lines.line and not lines.line.startswith("---"):
                row = lines.require(".+")[0]
                if not fields(entry, row, _DEVICE_FIELDS):
                    raise ValueError(row)
            if not entry:
                raise ValueError(f"Missing TAM information for {node[0]}")
            nodes[node[1]] = entry
        if not nodes:
            raise ValueError("No TAM nodes")
        return nodes
