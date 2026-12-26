"""Parse 'show ip nat timeout' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._routing import fields, lines_of
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_nat_timeout import ShowIpNatTimeoutResultWithNulls


class ShowIpNatTimeoutResult(TypedDict, total=False):
    """NAT timeouts in seconds."""

    tcp_seconds: int
    udp_seconds: int
    dyn_seconds: int
    sampling_seconds: int
    syn_seconds: int
    finrst_seconds: int


_FIELDS = (
    r"TCP:\s*(?P<tcp_seconds>.+)",
    r"UDP:\s*(?P<udp_seconds>.+)",
    r"DYN:\s*(?P<dyn_seconds>.+)",
    r"Sampling:\s*(?P<sampling_seconds>.+)",
    r"SYN:\s*(?P<syn_seconds>.+)",
    r"FINRST:\s*(?P<finrst_seconds>.+)",
)


@register(OS.CISCO_NXOS, "show ip nat timeout")
class ShowIpNatTimeoutParser(
    BaseParser[ShowIpNatTimeoutResult, "ShowIpNatTimeoutResultWithNulls"]
):
    """Parse 'show ip nat timeout' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.NAT})

    @classmethod
    def parse(cls, output: str) -> ShowIpNatTimeoutResult:
        """Parse 'show ip nat timeout' output."""
        rows = lines_of(output)
        if not rows or rows[0] != "IP NAT Timeout values (in sec)":
            raise ValueError(f"Expected NAT timeout heading: {rows[:1]}")
        data = [row for row in rows[1:] if not re.fullmatch("=+", row)]
        if not data:
            raise ValueError("Missing NAT timeout values")
        return cast(
            ShowIpNatTimeoutResult,
            fields(
                data,
                _FIELDS,
                **{key: int for key in ShowIpNatTimeoutResult.__annotations__},
            ),
        )
