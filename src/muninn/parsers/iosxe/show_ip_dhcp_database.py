"""Parse IOS-XE show ip dhcp database output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._dhcp import blocks, check_new, cli_lines, missing, seconds
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_dhcp_database import (
        ShowIpDhcpDatabaseResultWithNulls,
    )

DatabaseUrl = Annotated[str, SchemaDoc("DHCP database URL.")]


class DatabaseAgent(TypedDict, total=False):
    """Read and write history, status, timers, and transfer counters."""

    read: str
    written: str
    status: str
    delay_seconds: int
    timeout_seconds: int
    failures: int
    successes: int


class ShowIpDhcpDatabaseResult(TypedDict):
    """DHCP database agents keyed by URL."""

    agents: dict[DatabaseUrl, DatabaseAgent]


_URL = re.compile(r"URL\s*:\s*(\S+)")
_FIELDS = {
    "Read": "read",
    "Written": "written",
    "Status": "status",
    "Delay": "delay_seconds",
    "Timeout": "timeout_seconds",
    "Failures": "failures",
    "Successes": "successes",
}


def _agent(lines: list[str]) -> DatabaseAgent:
    agent: dict[str, str | int] = {}
    for line in lines:
        label, sep, value = line.partition(":")
        key = _FIELDS.get(label.strip())
        if not sep or key is None:
            raise ValueError(f"Invalid DHCP database field: {line}")
        check_new(agent, key, line)
        value = value.strip()
        if missing(value):
            continue
        if key.endswith("_seconds"):
            if (timer := seconds(value, line)) is not None:
                agent[key] = timer
        elif key in {"failures", "successes"}:
            if not value.isdecimal():
                raise ValueError(f"Invalid DHCP database counter: {line}")
            agent[key] = int(value)
        else:
            agent[key] = value
    return cast(DatabaseAgent, agent)


@register(OS.CISCO_IOSXE, "show ip dhcp database")
class ShowIpDhcpDatabaseParser(
    BaseParser[ShowIpDhcpDatabaseResult, "ShowIpDhcpDatabaseResultWithNulls"]
):
    """Parse show ip dhcp database."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.DHCP})

    @classmethod
    def parse(cls, output: str) -> ShowIpDhcpDatabaseResult:
        """Read the agent records after an optional command echo."""
        lines = cli_lines(output, cls.command)
        agents: dict[str, DatabaseAgent] = {}
        for header, body in blocks(lines, _URL):
            check_new(agents, header[1], header[0])
            if not body:
                raise ValueError(f"Missing database agent data: {header[0]}")
            agents[header[1]] = _agent(body)
        if not agents:
            raise ValueError("Missing DHCP database agents")
        return ShowIpDhcpDatabaseResult(agents=agents)
