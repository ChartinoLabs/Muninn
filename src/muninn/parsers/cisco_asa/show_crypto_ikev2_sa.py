"""Parse Cisco ASA ``show crypto ikev2 sa``."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines, counters
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.parsers.iosxe._fields import CELL, add, blocks, reported, sparse_row
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_crypto_ikev2_sa import (
        ShowCryptoIkev2SaResultWithNulls,
    )


class ChildSa(TypedDict):
    """Selector ranges and outbound SPI for a child association."""

    local_selector: str
    remote_selector: str
    outbound_spi: str


class Endpoint(TypedDict):
    """Tunnel address and UDP port."""

    address: str
    port: NotRequired[int]


class Tunnel(TypedDict):
    """Tunnel endpoints, negotiation details, and child associations."""

    local: Endpoint
    remote: Endpoint
    status: NotRequired[str]
    role: NotRequired[str]
    encryption: NotRequired[str]
    hash: NotRequired[str]
    dh_group: NotRequired[str]
    auth_sign: NotRequired[str]
    auth_verify: NotRequired[str]
    lifetime_seconds: NotRequired[int]
    active_seconds: NotRequired[int]
    child_sas: NotRequired[dict[Annotated[str, SchemaDoc("Inbound ESP SPI.")], ChildSa]]


class IkeSession(TypedDict, total=False):
    """Session state, counts, and identified tunnels."""

    status: str
    ike_count: int
    child_count: int
    tunnels: dict[Annotated[str, SchemaDoc("IKE tunnel ID.")], Tunnel]


class ShowCryptoIkev2SaResult(TypedDict):
    """IKEv2 security associations grouped by session."""

    sessions: dict[Annotated[str, SchemaDoc("IKE session ID.")], IkeSession]


_SESSION = (
    r"Session-id:\s*(\d+), Status:\s*([^,]+), "
    rf"IKE count:\s*({NUMBER}), CHILD count:\s*({NUMBER})"
)
_TUNNEL = rf"(\d+)\s+(\S+)/({NUMBER})\s+(\S+)/({NUMBER})\s+({CELL})(?:\s+({CELL}))?"
_SECURITY = re.compile(
    r"Encr: ([^,]+), Hash: ([^,]+), DH Grp:\s*([^,]+), "
    r"Auth sign: ([^,]+), Auth verify: (.+)"
)
_SELECTOR = r"(\S+/\d+ - \S+/\d+)"


def _endpoint(address: str, port: str) -> Endpoint:
    endpoint = Endpoint(address=address)
    if not is_unset(port):
        endpoint["port"] = int(port)
    return endpoint


def _tunnel(m: re.Match[str], rows: list[str]) -> Tunnel:
    tunnel = Tunnel(
        local=_endpoint(m[2], m[3]),
        remote=_endpoint(m[4], m[5]),
    )
    if not is_unset(m[6]):
        tunnel["status"] = m[6]
    if reported(m[7]):
        tunnel["role"] = m[7]
    lines = iter(rows)
    for line in lines:
        if match := re.fullmatch(rf"Child sa: local selector\s+{_SELECTOR}", line):
            remote_line = next(lines, "")
            spi_line = next(lines, "")
            remote = re.fullmatch(rf"remote selector\s+{_SELECTOR}", remote_line)
            spi = re.fullmatch(r"ESP spi in/out: (\S+)/(\S+)", spi_line)
            if not remote or not spi:
                raise ValueError(f"Invalid child SA: {line} {remote_line} {spi_line}")
            child = ChildSa(
                local_selector=match[1], remote_selector=remote[1], outbound_spi=spi[2]
            )
            add(tunnel.setdefault("child_sas", {}), spi[1], child, spi_line)
        else:
            _parameters(cast(dict, tunnel), line)
    return tunnel


def _parameters(entry: dict, line: str) -> None:
    if m := _SECURITY.fullmatch(line):
        keys = ("encryption", "hash", "dh_group", "auth_sign", "auth_verify")
        for key, value in zip(keys, m.groups(), strict=True):
            if not is_unset(value):
                add(entry, key, value, line)
    elif m := re.fullmatch(rf"Life/Active Time: ({NUMBER})/({NUMBER}) sec", line):
        for key, value in counters(
            ("lifetime_seconds", "active_seconds"), *m.groups()
        ).items():
            add(entry, key, value, line)
    else:
        raise ValueError(f"Invalid IKE tunnel row: {line}")


def _table(rows: list[str]) -> list[str]:
    table = []
    gaps = ()
    for line in rows:
        if line.split() == "Tunnel-id Local Remote Status Role".split():
            # Role is right aligned and may extend left of its label.
            gaps = (line.index("Status") - 3, line.index("Status") + 3)
        elif re.match(r"\d+\s", line) and len(line.split()) == 4:
            table.append(sparse_row(line, gaps))
        else:
            table.append(line)
    return table


@register(OS.CISCO_ASA, "show crypto ikev2 sa")
class ShowCryptoIkev2SaParser(
    BaseParser[ShowCryptoIkev2SaResult, "ShowCryptoIkev2SaResultWithNulls"]
):
    """Parser for Cisco ASA ``show crypto ikev2 sa``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIkev2SaResult:
        """Parse ``show crypto ikev2 sa`` CLI output."""
        rows = cli_lines(output)
        if not rows or rows[0] != "IKEv2 SAs:":
            raise ValueError(f"Missing IKEv2 heading: {rows[:1]}")
        result = ShowCryptoIkev2SaResult(sessions={})
        for header, body in blocks(rows[1:], _SESSION):
            session = IkeSession()
            if not is_unset(header[2]):
                session["status"] = header[2]
            cast(dict, session).update(
                counters(("ike_count", "child_count"), header[3], header[4])
            )
            add(result["sessions"], header[1], session, header[0])
            for m, lines in blocks(_table(body), _TUNNEL):
                add(session.setdefault("tunnels", {}), m[1], _tunnel(m, lines), m[0])
        if not result["sessions"]:
            raise ValueError("No IKEv2 sessions")
        return result
