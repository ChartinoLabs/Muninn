"""IOS RADIUS server status."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ios.show_aaa_servers import ShowAaaServersResultWithNulls

ServiceName = Annotated[
    str, SchemaDoc("RADIUS service label, such as `Authen`, `Author` or `Account`.")
]
ServerHost = Annotated[str, SchemaDoc("RADIUS server address or hostname.")]
ServerPorts = Annotated[
    str,
    SchemaDoc(
        "Authentication and accounting ports separated by a slash, such as `1812/1813`."
    ),
]


class ServiceErrors(TypedDict):
    """Cumulative errors for one RADIUS service."""

    timeouts: int
    failovers: int
    server_errors: NotRequired[int]
    transaction_failures: NotRequired[int]


class RadiusServer(TypedDict):
    """Endpoint and operational state."""

    services: NotRequired[dict[ServiceName, ServiceErrors]]
    auth_port: int
    acct_port: int
    state: NotRequired[str]
    dead_count: NotRequired[int]
    quarantined: NotRequired[bool]


class ShowAaaServersResult(TypedDict):
    """RADIUS servers by host and authentication/accounting port pair."""

    servers: dict[ServerHost, dict[ServerPorts, RadiusServer]]


_HEADER = re.compile(
    r"RADIUS: id \d+, priority \d+, host (\S+), auth-port (\d+), acct-port (\d+)"
)


_REQUEST = re.compile(
    r"(Authen|Author|Account): request \d+, timeouts (\d+), failover (\d+),"
)


def _parse_server(header: re.Match[str], body: str) -> RadiusServer:
    """Read status and cumulative transport and transaction failures."""
    _, auth, acct = header.groups()
    server = RadiusServer(auth_port=int(auth), acct_port=int(acct))
    service: ServiceErrors | None = None
    for raw in body.splitlines():
        line = raw.strip()
        if state := re.match(r"State: current (\w+)", line):
            server["state"] = state[1]
        elif dead := re.match(r"Dead: .*count (\d+)", line):
            server["dead_count"] = int(dead[1])
        elif quarantine := re.fullmatch(r"Quarantined: (Yes|No)", line):
            server["quarantined"] = quarantine[1] == "Yes"
        elif request := _REQUEST.match(line):
            service = ServiceErrors(timeouts=int(request[2]), failovers=int(request[3]))
            server.setdefault("services", {})[request[1]] = service
        elif service is not None:
            if errors := re.match(r"Response: .*server error (\d+)", line):
                service["server_errors"] = int(errors[1])
            elif failure := re.match(r"Transaction: success \d+, failure (\d+)", line):
                service["transaction_failures"] = int(failure[1])
    return server


@register(OS.CISCO_IOS, "show aaa servers")
class ShowAaaServersParser(
    BaseParser[ShowAaaServersResult, "ShowAaaServersResultWithNulls"]
):
    """Parse IOS AAA server summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA})

    @classmethod
    def parse(cls, output: str) -> ShowAaaServersResult:
        """Read only endpoint data and server health, ignoring transaction traces."""
        servers: dict[str, dict[str, RadiusServer]] = {}
        for block in re.split(r"(?m)(?=^RADIUS:)", output):
            title, _, body = block.strip().partition("\n")
            header = _HEADER.fullmatch(title.strip())
            if header:
                host, auth, acct = header.groups()
                endpoints = servers.setdefault(host, {})
                ports = f"{auth}/{acct}"
                if ports in endpoints:
                    msg = f"Ambiguous RADIUS endpoint at {host} on ports {ports}"
                    raise ValueError(msg)
                endpoints[ports] = _parse_server(header, body)
        if not servers:
            msg = "No RADIUS servers found"
            raise ValueError(msg)
        return {"servers": servers}
