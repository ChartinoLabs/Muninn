"""Parse IOS-XE show auto install stat output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import read_fields
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.registry import register
from muninn.schema import AddressFamily
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_auto_install_stat import (
        ShowAutoInstallStatResultWithNulls,
    )


class InstallStatus(TypedDict):
    """AutoInstall status and files for an address family."""

    status: NotRequired[str]
    dhcp_server: NotRequired[str]
    tftp_server: NotRequired[str]
    network_config_file: NotRequired[str]
    device_config_file: NotRequired[str]
    device_image_file: NotRequired[str]


class ShowAutoInstallStatResult(TypedDict):
    """AutoInstall and AutoIP status."""

    address_families: NotRequired[dict[AddressFamily, InstallStatus]]
    auto_ip_status: NotRequired[str]


def _ipv4(lines: Lines) -> InstallStatus:
    row = lines.expect(r"IPv4 Status\s*:\s*(.*)")
    values = [row[0]]
    while field := lines.take(r"(?!IPv6 |AutoIP )[^:]+:.*"):
        values.append(field[0])
    labels = {
        "IPv4 Status": "status",
        "DHCP Server": "dhcp_server",
        "TFTP Server": "tftp_server",
        "Network Config File": "network_config_file",
        "Device Config File": "device_config_file",
        "Device Image File": "device_image_file",
    }
    return cast(InstallStatus, read_fields(values, labels, set(), strict=True))


@register(OS.CISCO_IOSXE, "show auto install stat")
class ShowAutoInstallStatParser(
    BaseParser[ShowAutoInstallStatResult, "ShowAutoInstallStatResultWithNulls"]
):
    """Parse show auto install stat on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM, ParserTag.DHCP})

    @classmethod
    def parse(cls, output: str) -> ShowAutoInstallStatResult:
        """Read the CLI output."""
        lines = Lines(output, "show auto install stat")
        result = ShowAutoInstallStatResult()
        if lines.next_line.startswith("IPv4 Status"):
            result["address_families"] = {"IPv4": _ipv4(lines)}
        if row := lines.take(r"IPv6 Status\s*:\s*(.*)"):
            entry = InstallStatus()
            if has_value(row[1]):
                entry["status"] = row[1]
            if file := lines.value(r"IPv6 Device Config File\s*:\s*(.*)"):
                entry["device_config_file"] = file
            result.setdefault("address_families", {})["IPv6"] = entry
        if status := lines.value(r"AutoIP Status\s*:\s*(.+)"):
            result["auto_ip_status"] = status
        lines.take("No Auto IP data")
        lines.finish()
        return result
