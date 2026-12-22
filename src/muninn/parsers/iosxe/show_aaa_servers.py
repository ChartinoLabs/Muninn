"""Parse IOS-XE show aaa servers."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_aaa_servers import ShowAaaServersResultWithNulls

ServiceLabel = Annotated[
    str, SchemaDoc("RADIUS service label, such as `Authen`, `Author` or `Account`.")
]
ServerName = Annotated[str, SchemaDoc("RADIUS server name from the hostname field.")]


class ServiceStats(TypedDict):
    """Per-service counters, excluding nested dot1x and MAC subtotals."""

    requests: int
    timeouts: int
    failovers: int
    retransmissions: int
    unexpected: int
    server_errors: int
    incorrect: int
    failures: int
    malformed: int
    bad_authenticators: int
    throttled_timeouts: NotRequired[int]
    throttled_failures: NotRequired[int]


class RadiusServer(TypedDict):
    """A configured RADIUS server identified by its unique IOS name."""

    address: str
    auth_port: int
    accounting_port: int
    state: str
    dead_count: int
    quarantined: bool
    services: NotRequired[dict[ServiceLabel, ServiceStats]]


def _services(block: str) -> dict[str, ServiceStats]:
    """Read aggregate service counters before any method breakdown."""
    services: dict[str, ServiceStats] = {}
    for section in re.split(r"(?m)^ +(?=(?:Authen|Author|Account):)", block):
        request = re.match(
            r"(Authen|Author|Account): request (\d+), timeouts (\d+), failover"
            r" (\d+), retransmission (\d+)",
            section,
        )
        response = re.search(
            r"Response: unexpected (\d+), server error (\d+), incorrect (\d+)", section
        )
        transaction = re.search(r"Transaction: success \d+, failure (\d+)", section)
        malformed = re.search(r"Malformed responses: (\d+)", section)
        bad = re.search(r"Bad authenticators: (\d+)", section)
        if request and response and transaction and malformed and bad:
            services[request[1]] = ServiceStats(
                requests=int(request[2]),
                timeouts=int(request[3]),
                failovers=int(request[4]),
                retransmissions=int(request[5]),
                unexpected=int(response[1]),
                server_errors=int(response[2]),
                incorrect=int(response[3]),
                failures=int(transaction[1]),
                malformed=int(malformed[1]),
                bad_authenticators=int(bad[1]),
            )
            throttled = re.search(
                r"Throttled: transaction \d+, timeout (\d+), failure (\d+)", section
            )
            if throttled:
                services[request[1]]["throttled_timeouts"] = int(throttled[1])
                services[request[1]]["throttled_failures"] = int(throttled[2])
    return services


class ShowAaaServersResult(TypedDict):
    """Fields reported by show aaa servers."""

    servers: dict[ServerName, RadiusServer]


@register(OS.CISCO_IOSXE, r"show aaa servers")
class ShowAaaServersParser(
    BaseParser[ShowAaaServersResult, "ShowAaaServersResultWithNulls"]
):
    """Parse show aaa servers."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA})

    @classmethod
    def parse(cls, output: str) -> ShowAaaServersResult:
        """Extract structured data from the CLI reply."""
        servers: dict[str, RadiusServer] = {}
        for block in re.split(r"(?m)^RADIUS: ", output)[1:]:
            header = re.search(
                r"host (\S+), auth-port (\d+), acct-port (\d+), hostname (\S+)", block
            )
            state = re.search(r"State: current (\S+?),", block)
            dead = re.search(r"Dead: total time \S+, count (\d+)", block)
            quarantine = re.search(r"Quarantined: (\S+)", block)
            if header and state and dead and quarantine:
                address, auth, acct, name = header.groups()
                servers[name] = RadiusServer(
                    address=address,
                    auth_port=int(auth),
                    accounting_port=int(acct),
                    state=state[1],
                    dead_count=int(dead[1]),
                    quarantined=quarantine[1] == "Yes",
                )
                if services := _services(block):
                    servers[name]["services"] = services
        if not servers:
            msg = "No RADIUS servers found"
            raise ValueError(msg)
        return {"servers": servers}
