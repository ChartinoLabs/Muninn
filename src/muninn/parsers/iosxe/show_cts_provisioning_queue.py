"""Parse IOS-XE show cts provisioning queue output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cts_servers import ServerAddress
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import IP_ADDRESS, Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cts_provisioning_queue import (
        ShowCtsProvisioningQueueResultWithNulls,
    )


ServerType = Annotated[str, SchemaDoc("Provisioning server type.")]


class Provisioning(TypedDict):
    """Provisioning status, authority ID, and optional queue annotations."""

    provisioned: NotRequired[str]
    aid: NotRequired[str]
    marker: NotRequired[str]
    command: NotRequired[str]


class ShowCtsProvisioningQueueResult(TypedDict):
    """Queue entries by address and server type."""

    servers: dict[ServerAddress, dict[ServerType, Provisioning]]


@register(OS.CISCO_IOSXE, "show cts provisioning queue")
class ShowCtsProvisioningQueueParser(
    BaseParser[
        ShowCtsProvisioningQueueResult, "ShowCtsProvisioningQueueResultWithNulls"
    ]
):
    """Parse show cts provisioning queue."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCtsProvisioningQueueResult:
        """Read show cts provisioning queue output."""
        lines = Lines.cts(output, "sh(?:ow)? cts provisioning queue")
        servers: dict[str, dict[str, Provisioning]] = {}
        while lines.rows:
            row = lines.expect(
                rf"Server:\s*({IP_ADDRESS}), Type:\s*(.+?), Provisioned:\s*(.+?)"
                r"(?:\s+(>+)|\s+\((.+)\))?"
            )
            entry = Provisioning()
            if has_value(row[3]):
                entry["provisioned"] = row[3]
            if row[4]:
                entry["marker"] = row[4]
            if row[5]:
                entry["command"] = row[5]
            if aid := lines.value(r"AID:\s*(\S+)"):
                entry["aid"] = aid
            add(servers.setdefault(row[1], {}), row[2], entry, row[0])
        if not servers:
            raise ValueError("Missing provisioning queue entries")
        return {"servers": servers}
