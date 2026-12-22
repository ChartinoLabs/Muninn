"""Parser for 'show macsec mka summary' on IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._macsec import add_role, session_rows
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_macsec_mka_summary import (
        MacsecMkaSummaryResultWithNulls,
    )

NodeLocation = Annotated[str, SchemaDoc("Node location.")]


class SummaryFields(TypedDict):
    """Security state and key selection of one session."""

    status: str
    cipher_suite: str
    key_chain: str
    psk_eap: NotRequired[str]
    ckn: NotRequired[str]


class MacsecMkaSessionEntry(SummaryFields):
    """Session with an optional concurrent fallback participant."""

    fallback: NotRequired[SummaryFields]


class MacsecMkaSummaryResult(TypedDict):
    """Sessions by node and canonical interface, plus reported totals."""

    nodes: dict[NodeLocation, dict[InterfaceName, MacsecMkaSessionEntry]]
    total_sessions: int
    secured_sessions: NotRequired[int]
    pending_sessions: NotRequired[int]
    suspended_sessions: NotRequired[int]
    active_sessions: NotRequired[int]
    node_names: NotRequired[list[str]]


_ROW = re.compile(
    r"(?P<interface>\S+)\s+(?P<status>Secured|Pending|Suspended|Active|Init)\s+"
    r"(?P<cipher_suite>\S+)\s+(?P<key_chain>\S+)"
    r"(?:\s+(?P<psk_eap>\S+)(?:\s+(?P<ckn>\S+))?)?"
)
_TOTAL = re.compile(
    r"^[ \t]*(Total\s+MACSec|Secured|Pending|Suspended|Active)"
    r"\s+Sessions\s*:\s*(\d+)\s*$",
    re.I | re.M,
)


def _sessions(output: str) -> dict[str, dict[str, MacsecMkaSessionEntry]]:
    ports: dict[tuple[str, str], dict[str, MacsecMkaSessionEntry]] = {}
    for node, port, row in session_rows(output, _ROW):
        if not node:
            raise ValueError("Missing node heading for MACsec session")
        entry = MacsecMkaSessionEntry(
            status=row["status"],
            cipher_suite=row["cipher_suite"],
            key_chain=row["key_chain"],
        )
        if row["psk_eap"]:
            entry["psk_eap"] = row["psk_eap"]
        if row["ckn"]:
            entry["ckn"] = row["ckn"]
        add_role(ports.setdefault((node, port), {}), row["psk_eap"], entry)

    nodes: dict[str, dict[str, MacsecMkaSessionEntry]] = {}
    for (node, port), roles in ports.items():
        main = roles.get("principal") or roles["fallback"]
        if len(roles) == 2:
            main["fallback"] = roles["fallback"]
        nodes.setdefault(node, {})[port] = main
    return nodes


@register(OS.CISCO_IOSXR, "show macsec mka summary")
class ShowMacsecMkaSummaryParser(
    BaseParser[MacsecMkaSummaryResult, "MacsecMkaSummaryResultWithNulls"]
):
    """Parse MKA summary tables with and without active fallback."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MACSEC, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> MacsecMkaSummaryResult:
        """Retain reported session totals, including explicit zero-session replies."""
        totals: dict[str, int] = {}
        for name, value in _TOTAL.findall(output):
            key = name.split()[0].lower() + "_sessions"
            if key in totals:
                raise ValueError(f"Duplicate MACsec total {key}")
            totals[key] = int(value)
        if "total_sessions" not in totals:
            raise ValueError("No MACsec MKA summary counters found in output")
        nodes = _sessions(output)
        if totals["total_sessions"] and not nodes:
            raise ValueError("No rows for reported MACsec sessions")
        result = cast(MacsecMkaSummaryResult, {"nodes": nodes, **totals})
        if nodes:
            result["node_names"] = list(nodes)
        return result
