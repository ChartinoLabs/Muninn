"""Parse IOS-XE show sdwan appqoe tcpopt status output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._appqoe import banner, properties

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_appqoe_tcpopt_status import (
        ShowSdwanAppqoeTcpoptStatusResultWithNulls,
    )


class ShowSdwanAppqoeTcpoptStatusResult(TypedDict):
    """Operational states for TCP optimization and proxying."""

    tcp_opt_operational_state: NotRequired[str]
    tcp_proxy_operational_state: NotRequired[str]


@register(OS.CISCO_IOSXE, "show sdwan appqoe tcpopt status")
class ShowSdwanAppqoeTcpoptStatusParser(
    BaseParser[
        ShowSdwanAppqoeTcpoptStatusResult, "ShowSdwanAppqoeTcpoptStatusResultWithNulls"
    ]
):
    """Parse show sdwan appqoe tcpopt status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanAppqoeTcpoptStatusResult:
        """Read show sdwan appqoe tcpopt status output."""
        lines = banner(output, cls.command, "TCP-OPT Status")
        lines.expect("Status")
        lines.expect("-+")
        result = properties(lines, ShowSdwanAppqoeTcpoptStatusResult)
        lines.finish()
        return cast(ShowSdwanAppqoeTcpoptStatusResult, result)
