"""Parse OneAccess OneOS 'show sntp' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    cells,
    insert,
    lines,
    port,
    read_fields,
)
from muninn.patterns import IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_sntp import ShowSntpResultWithNulls

ServerAddress = Annotated[str, SchemaDoc("SNTP server address.")]


class Server(TypedDict):
    """SNTP server synchronization."""

    source: NotRequired[str]
    stratum: NotRequired[int]
    version: NotRequired[int]
    last: NotRequired[str]
    receive: NotRequired[str]
    learn_from: NotRequired[str]
    interface: NotRequired[str]
    failed_auth_packets: NotRequired[int]


class ShowSntpResult(TypedDict):
    """SNTP servers, broadcast mode, and authentication."""

    servers: NotRequired[dict[ServerAddress, Server]]
    vrfs: NotRequired[dict[VrfName, dict[ServerAddress, Server]]]
    broadcast_client_mode: NotRequired[str]
    authentication: NotRequired[str]


_SHORT = "server source stratum version last receive"
_LONG = _SHORT + " learn-from interface vrf failed-auth-pkts"
_KEYS = (
    "source",
    "stratum",
    "version",
    "last",
    "receive",
    "learn_from",
    "interface",
    "vrf",
    "failed_auth_packets",
)
_CONVERT = {
    "source": port,
    "stratum": int,
    "version": int,
    "interface": port,
    "failed_auth_packets": int,
}


def _columns(row: str, heading: str) -> list[str | None]:
    # A long source may push later columns past their headings. A blank
    # Last column leaves a double-width gap after Version on both releases.
    starts = [m.start() for m in re.finditer(r"\S+", heading)]
    fields = list(re.finditer(r"[A-Za-z][\w-]* \d[\d/.]*(?=\s|$)|\S+", row))
    if len(fields) == len(starts):
        return [m[0] for m in fields]
    if len(fields) == len(starts) - 1 and fields[4].start() - fields[3].start() >= 17:
        return [m[0] for m in fields[:4]] + [None] + [m[0] for m in fields[4:]]
    # For other gaps retain the positions of the remaining padded cells.
    values: list[str | None] = [None] * len(starts)
    first = 0
    for m in fields:
        if first >= len(starts):
            raise ValueError(f"Invalid SNTP row: {row}")
        index = min(range(first, len(starts)), key=lambda i: abs(starts[i] - m.start()))
        first = index + 1
        values[index] = m[0]
    return values


def _server(result: dict, row: str, heading: str) -> None:
    address, *values = _columns(row, heading)
    if not address or not any(values):
        raise ValueError(f"Invalid SNTP row: {row}")
    if values[0] and not re.fullmatch(r"\S+ \d[\d/.]*|-+|N/A", values[0]):
        raise ValueError(f"Invalid SNTP source: {row}")
    entry = cells(row, _KEYS[: len(values)], values, _CONVERT)
    vrf = entry.pop("vrf", None)
    servers = (
        result.setdefault("vrfs", {}).setdefault(vrf, {})
        if vrf
        else result.setdefault("servers", {})
    )
    insert(servers, address, entry, row)


@register(OS.ONEACCESS_ONEOS, "show sntp")
class ShowSntpParser(BaseParser[ShowSntpResult, "ShowSntpResultWithNulls"]):
    """Parse 'show sntp'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSntpResult:
        """Read SNTP servers, broadcast mode, and authentication."""
        heading, *rows = lines(output, cls.command)
        header = " ".join(heading.split())
        if header not in (_SHORT, _LONG) or not rows:
            raise ValueError(f"Invalid SNTP table: {heading}")
        result: dict = {}
        while rows:
            row = rows.pop(0)
            if IPV4_ADDRESS_RE.fullmatch(row.split()[0]):
                if rows and re.fullmatch(r"(?:\d+|-+|N/A)\s+.+", rows[0]):
                    row += "  " + rows.pop(0)
                _server(result, row, heading)
            else:
                read_fields(
                    result,
                    row,
                    {
                        r"broadcast client mode is (.+)": ("broadcast_client_mode",),
                        r"SNTP Authentication is (.+)": ("authentication",),
                    },
                )
        return cast(ShowSntpResult, result)
