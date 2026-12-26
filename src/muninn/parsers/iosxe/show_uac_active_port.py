"""Parse IOS-XE uplink autoconfiguration state and scores by interface."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._uac import ActivePort, active_table, status

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_uac_active_port import ShowUacActivePortResultWithNulls


class ShowUacActivePortResult(TypedDict):
    """Uplink autoconfiguration status and active interfaces."""

    uplink_autoconfig: str
    interfaces: dict[InterfaceName, ActivePort]


@register(OS.CISCO_IOSXE, "show uac active-port")
class ShowUacActivePortParser(
    BaseParser[ShowUacActivePortResult, "ShowUacActivePortResultWithNulls"]
):
    """Parse uplink autoconfiguration state and scores by interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowUacActivePortResult:
        """Read both SVI and Initialized table layouts."""
        state, lines = status(output)
        entries = active_table(lines, ports=True)
        return ShowUacActivePortResult(
            uplink_autoconfig=state, interfaces=cast(dict[str, ActivePort], entries)
        )
