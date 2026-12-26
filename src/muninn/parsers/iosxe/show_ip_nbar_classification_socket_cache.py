"""Parse the IOS-XE NBAR classification socket cache."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._cli import UNSET
from ._fields import add, cli_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_nbar_classification_socket_cache import (
        ShowIpNbarClassificationSocketCacheResultWithNulls,
    )

ServerAddress = Annotated[str, SchemaDoc("Server IP address.")]
ServerPort = Annotated[str, SchemaDoc("Server port number.")]
Protocol = Annotated[str, SchemaDoc("Socket transport protocol.")]


class Socket(TypedDict):
    """Classification and expiry of a cached socket."""

    application_name: NotRequired[str]
    is_valid: NotRequired[str]
    is_blacklist: NotRequired[str]
    is_learn_phase: NotRequired[str]
    max_time_to_expiry_seconds: NotRequired[int | str]
    entry_type: NotRequired[str]
    hit_count: NotRequired[int]


class ShowIpNbarClassificationSocketCacheResult(TypedDict):
    """Sockets by VRF, server address, port, and protocol."""

    vrfs: dict[VrfName, dict[ServerAddress, dict[ServerPort, dict[Protocol, Socket]]]]


def _cells(line: str) -> list[str]:
    values = [cell.strip() for cell in line.split("|")]
    if len(values) != 13 or values[0] or values[-1]:
        raise ValueError(f"Invalid NBAR row: {line}")
    return values[1:-1]


def _socket(values: list[str], line: str) -> Socket:
    keys = (
        "application_name",
        "is_valid",
        "is_blacklist",
        "is_learn_phase",
        "max_time_to_expiry_seconds",
        "entry_type",
        "hit_count",
    )
    fields: dict[str, object] = {}
    for key, value in zip(keys, values, strict=True):
        if not value or value.casefold() in UNSET:
            continue
        if key == "max_time_to_expiry_seconds" and value.casefold() == "never":
            fields[key] = value
        elif key in {"max_time_to_expiry_seconds", "hit_count"}:
            if not value.isdecimal():
                raise ValueError(f"Invalid socket counter: {line}")
            fields[key] = int(value)
        else:
            fields[key] = value
    return cast(Socket, fields)


@register(
    OS.CISCO_IOSXE,
    r"show ip nbar classification socket-cache (?P<count>\d+)",
    doc_template="show ip nbar classification socket-cache <count>",
)
class ShowIpNbarClassificationSocketCacheParser(
    BaseParser[
        ShowIpNbarClassificationSocketCacheResult,
        "ShowIpNbarClassificationSocketCacheResultWithNulls",
    ]
):
    """Parse the IOS-XE NBAR classification socket cache."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.QOS})

    @classmethod
    def parse(cls, output: str) -> ShowIpNbarClassificationSocketCacheResult:
        """Use the pipe delimiters even where the address column is shortened."""
        lines = cli_lines(output)
        if lines and re.fullmatch(
            r"(?:\S+[#>]\s*)?sh ip nbar classification socket-cache \d+", lines[0], re.I
        ):
            lines.pop(0)
        if len(lines) < 5 or not re.fullmatch(r"\|(?:-+\|){11}", lines[3]):
            raise ValueError(f"Invalid NBAR table: {lines[:4]}")
        header = [
            " ".join(filter(None, column))
            for column in zip(*map(_cells, lines[:3]), strict=True)
        ]
        if header != [
            "server ip",
            "vrf",
            "port",
            "proto",
            "application name",
            "is valid",
            "is black list",
            "is learn phase",
            "max time to expiry (sec)",
            "entry type",
            "hit count",
        ]:
            raise ValueError(f"Invalid NBAR heading: {lines[:3]}")
        result = ShowIpNbarClassificationSocketCacheResult(vrfs={})
        for line in lines[4:]:
            address, vrf, port, protocol, *values = _cells(line)
            if not address or not vrf or not port.isdecimal() or not protocol:
                raise ValueError(f"Invalid NBAR socket: {line}")
            servers = result["vrfs"].setdefault(vrf, {})
            protocols = servers.setdefault(address, {}).setdefault(port, {})
            add(protocols, protocol, _socket(values, line), line)
        return result
