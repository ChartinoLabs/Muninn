"""Parse IOS-XE show snmp host."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_snmp_host import ShowSnmpHostResultWithNulls

NotificationHost = Annotated[str, SchemaDoc("Host address or hostname.")]
DestinationPort = Annotated[str, SchemaDoc("Destination port number.")]
NotificationType = Annotated[str, SchemaDoc("SNMP notification type, such as `trap`.")]
SecurityModel = Annotated[
    str, SchemaDoc("SNMP security model including the security level when shown.")
]


class ShowSnmpHostResult(TypedDict):
    """Fields reported by show snmp host."""

    hosts: dict[
        NotificationHost,
        dict[DestinationPort, dict[NotificationType, dict[SecurityModel, int]]],
    ]


@register(OS.CISCO_IOSXE, r"show snmp host")
class ShowSnmpHostParser(BaseParser[ShowSnmpHostResult, "ShowSnmpHostResultWithNulls"]):
    """Parse show snmp host."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SNMP})

    @classmethod
    def parse(cls, output: str) -> ShowSnmpHostResult:
        """Extract structured data from the CLI reply."""
        hosts: dict[str, dict[str, dict[str, dict[str, int]]]] = {}
        for match in re.finditer(
            r"Notification host:\s*(\S+)\s+udp-port:\s*(\d+)\s+type:\s*(\S+)"
            r"\s+user:.*?security model:\s*([^\n]+)",
            output,
        ):
            address, port, kind, security = match.groups()
            models = (
                hosts.setdefault(address, {}).setdefault(port, {}).setdefault(kind, {})
            )
            model = security.strip()
            models[model] = models.get(model, 0) + 1
        if not hosts:
            msg = "No SNMP notification hosts found"
            raise ValueError(msg)
        return {"hosts": hosts}
