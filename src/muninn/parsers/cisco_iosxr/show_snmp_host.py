"""Parse IOS-XR show snmp host."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_snmp_host import HostsWithNulls

UserName = Annotated[str, SchemaDoc("SNMP username or community name.")]
HostAddress = Annotated[str, SchemaDoc("Host address or hostname.")]
PortNumber = Annotated[str, SchemaDoc("Destination port number.")]
NotificationType = Annotated[str, SchemaDoc("SNMP notification type, such as `trap`.")]


class Security(TypedDict, total=False):
    """Security settings for a notification user."""

    security_model: str


class Host(Security, total=False):
    """Notification settings by user."""

    users: dict[UserName, Security]


Destinations = dict[HostAddress, dict[PortNumber, dict[NotificationType, Host]]]


class Hosts(TypedDict, total=False):
    """Hosts by address, UDP port and notification type, scoped by VRF."""

    vrfs: dict[VrfName, Destinations]
    hosts: Destinations


_HOST = re.compile(
    r"Notification host:\s+(\S+) udp-port:\s+(\d+)(?:-(\S+))?\s+type:\s+(\S+)"
)


def _destination(line: str, result: Hosts) -> Host:
    m = _HOST.fullmatch(line)
    if not m:
        raise ValueError(f"Invalid notification host: {line}")
    hosts = (
        result.setdefault("vrfs", {}).setdefault(m[3], {})
        if m[3]
        else result.setdefault("hosts", {})
    )
    return hosts.setdefault(m[1], {}).setdefault(m[2], {}).setdefault(m[4], {})


def _security(line: str, host: Host) -> None:
    user, _, model = line.removeprefix("user:").partition("security model:")
    user = user.strip()
    entry: Security = host
    if user.lower() not in {"", "-", "none", "n/a"}:
        users = host.setdefault("users", {})
        if user in users:
            raise ValueError(f"Duplicate notification user: {user}")
        entry = users[user] = {}
    if model.strip().lower() not in {"", "-", "none", "n/a"}:
        entry["security_model"] = model.strip()


@register(OS.CISCO_IOSXR, "show snmp host")
class ShowSnmpHostParser(BaseParser[Hosts, "HostsWithNulls"]):
    """Parse show snmp host."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SNMP})

    @classmethod
    def parse(cls, output: str) -> Hosts:
        """Read IOS-XR snmp host output."""
        result: Hosts = {}
        host: Host | None = None
        output = re.sub(
            r"\r?\n[ \t]+(?=(?:security model:|udp-port:|type:))", " ", output
        )
        for raw in output.splitlines():
            line = raw.strip()
            if line.startswith("Notification host:"):
                host = _destination(line, result)
            elif line.startswith("Notification "):
                host = None
            elif host is not None and line.startswith("user:"):
                _security(line, host)
        if not result:
            raise ValueError("No SNMP hosts")
        return result
