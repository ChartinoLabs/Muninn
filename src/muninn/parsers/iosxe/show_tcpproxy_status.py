"""Parse IOS-XE show tcpproxy status output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._appqoe import banner, properties

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_tcpproxy_status import (
        ShowTcpproxyStatusResultWithNulls,
    )


class Configuration(TypedDict):
    """Proxy settings."""

    vpg_name: NotRequired[str]
    vpg_ip_addr: NotRequired[str]
    vpg_ip_mask: NotRequired[str]
    sng_name: NotRequired[str]
    sng_ip_addr: NotRequired[str]


class Status(TypedDict):
    """Proxy operational status."""

    operational_state: NotRequired[str]


class ShowTcpproxyStatusResult(TypedDict):
    """Proxy configuration and status."""

    configuration: NotRequired[Configuration]
    status: NotRequired[Status]


@register(OS.CISCO_IOSXE, "show tcpproxy status")
class ShowTcpproxyStatusParser(
    BaseParser[ShowTcpproxyStatusResult, "ShowTcpproxyStatusResultWithNulls"]
):
    """Parse show tcpproxy status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowTcpproxyStatusResult:
        """Read show tcpproxy status output."""
        lines = banner(output, cls.command, "TCP Proxy Status")
        result = ShowTcpproxyStatusResult()
        if lines.take("Configuration"):
            lines.expect("-+")
            config = cast(Configuration, properties(lines, Configuration))
            if "vpg_name" in config:
                config["vpg_name"] = canonical_interface_name(
                    config["vpg_name"], os=OS.CISCO_IOSXE
                )
            result["configuration"] = config
        if lines.take("Status"):
            lines.expect("-+")
            result["status"] = cast(Status, properties(lines, Status))
        lines.finish()
        if not result:
            raise ValueError("No proxy status or configuration")
        return result
