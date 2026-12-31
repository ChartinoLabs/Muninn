"""Parse 'show time' on Cisco AireOS."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import (
    ServerIndex,
    cells,
    lines,
    put,
    sections,
    settings,
    split_at,
    table,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_time import ShowTimeResultWithNulls


class Server(TypedDict, total=False):
    """NTP server, key, and synchronization status."""

    ntp_key_index: int
    ntp_server: str
    status: str
    ntp_msg_auth_status: str


class Ntp(TypedDict, total=False):
    """NTP parameters and server status by index."""

    ntp_version: int
    ntp_polling_interval: int
    servers: dict[ServerIndex, Server]


class ShowTimeResult(TypedDict, total=False):
    """Local time and synchronization."""

    time: str
    timezone_delta: str
    timezone_location: str
    ntp_servers: Ntp


def _server(row: str, header: str) -> list[str]:
    # The two status columns move with the length of the server address.
    words = list(re.finditer(r"\S+(?: \S+)*", row))
    if len(words) == 5 and words[0][0].isdecimal():
        return [word[0] for word in words]
    fields = [""] * 5
    for word in words:
        if word.start() < header.index("NTP"):
            column = 0
        elif word.start() < header.index("Server") - len("NTP "):
            column = 1
        elif word.start() < header.rindex("NTP"):
            column = 3 if fields[2] or " " in word[0] else 2
        else:
            column = 4
        if fields[column]:
            raise ValueError(f"Invalid NTP row: {row}")
        fields[column] = word[0]
    if not fields[0].isdecimal() or len(words) < 3:
        raise ValueError(f"Invalid NTP row: {row}")
    return fields


def _ntp(rows: list[str]) -> dict:
    fields, rows = split_at(rows, "Index")
    result = settings(
        fields,
        {
            "NTP Version": ("ntp_version", int),
            "NTP Polling Interval": ("ntp_polling_interval", int),
        },
    )
    servers: dict = {}
    for row in table(rows, "Index NTP Key Index NTP Server Status NTP Msg Auth Status"):
        index, *parts = _server(row, rows[0])
        values = cells(
            row,
            (("ntp_key_index", int), "ntp_server", "status", "ntp_msg_auth_status"),
            parts,
        )
        put(servers, index, values, row)
    result["servers"] = servers
    return result


@register(OS.CISCO_AIREOS, "show time")
class ShowTimeParser(BaseParser[ShowTimeResult, "ShowTimeResultWithNulls"]):
    """Parse 'show time'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowTimeResult:
        """Read the clock, timezone, and NTP server table."""
        groups = sections(lines(output), {"NTP Servers"})
        result = settings(
            groups[""],
            {
                "Time": "time",
                "Timezone delta": "timezone_delta",
                "Timezone location": "timezone_location",
            },
        )
        if "NTP Servers" in groups:
            result["ntp_servers"] = _ntp(groups["NTP Servers"])
        if not result:
            raise ValueError("Missing clock information")
        return cast(ShowTimeResult, result)
