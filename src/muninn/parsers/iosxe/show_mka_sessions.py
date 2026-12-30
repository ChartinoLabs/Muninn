"""Parser for 'show mka sessions' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._columns import output_lines
from muninn.parsers.iosxe._fields import (
    add,
    counter_value,
    is_placeholder,
    report_cells,
)
from muninn.parsers.iosxe._switching_ports import SELECTED_PORT, port_lines
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mka_sessions import ShowMkaSessionsResultWithNulls


VirtualPort = Annotated[
    str, SchemaDoc("Local virtual port ID or an empty string when absent.")
]


class MkaSessionEntry(TypedDict):
    """One MKA session row from 'show mka sessions'."""

    interface: str
    local_tx_sci: NotRequired[str]
    policy_name: NotRequired[str]
    inherited: NotRequired[str]
    key_server: NotRequired[str]
    port_id: NotRequired[str]
    peer_rx_sci: NotRequired[str]
    macsec_peers: NotRequired[str]
    status: NotRequired[str]
    ckn: NotRequired[str]
    probe_count: NotRequired[int]
    ca_type: NotRequired[str]


class MkaVirtualPorts(TypedDict):
    """Multiple sessions on a single interface, keyed by local virtual port."""

    by_port: dict[VirtualPort, MkaSessionEntry]


class ShowMkaSessionsResult(TypedDict):
    """Schema for 'show mka sessions' parsed output.

    The ``sessions`` mapping is keyed by the canonical interface name. When the
    device reports no MKA sessions, the mapping is empty and totals are included
    when printed in the header block. Multiple virtual ports
    on one interface are grouped under by_port instead of replacing a row.
    """

    total_mka_sessions: NotRequired[int]
    secured_sessions: NotRequired[int]
    pending_sessions: NotRequired[int]
    sessions: dict[InterfaceName, MkaSessionEntry | MkaVirtualPorts]


_TOTAL_RE = re.compile(rf"^Total\s+MKA\s+Sessions\.+\s*(?P<value>{NUMBER})\s*$", re.I)
_SECURED_RE = re.compile(rf"^Secured\s+Sessions\.+\s*(?P<value>{NUMBER})\s*$", re.I)
_PENDING_RE = re.compile(rf"^Pending\s+Sessions\.+\s*(?P<value>{NUMBER})\s*$", re.I)

# Row 1 header: ``Interface  Local-TxSCI  Policy-Name  Inherited  Key-Server``
# Row 2 header: ``Port-ID    Peer-RxSCI   MACsec-Peers Status     CKN``
_HEADER_TOP_RE = re.compile(
    r"^\s*Interface\s+Local-TxSCI\s+Policy-Name\s+Inherited\s+Key-Server"
    r"(?:\s+Probe\s+Count)?\s*$",
    re.I,
)
_HEADER_BOTTOM_RE = re.compile(
    r"^\s*Port-ID\s+Peer-RxSCI\s+MACsec-Peers\s+Status\s+CKN(?:\s+CA-Type)?\s*$",
    re.I,
)
_SEP_RE = re.compile(r"^=+\s*$")


class _Columns(TypedDict):
    """Column slice indexes derived from a header row."""

    starts: list[int]
    names: list[str]


def _column_slices(header: str) -> _Columns:
    """Return (column_start, column_name) for each whitespace-separated header."""
    columns = list(re.finditer(r"Probe\s+Count|\S+", header, re.I))
    if len(columns) == 6:
        names = (
            [
                "Interface",
                "Local-TxSCI",
                "Policy-Name",
                "Inherited",
                "Key-Server",
                "Probe Count",
            ]
            if header.lstrip().lower().startswith("interface")
            else ["Port-ID", "Peer-RxSCI", "MACsec-Peers", "Status", "CKN", "CA-Type"]
        )
        return {"starts": [m.start() for m in columns], "names": names}
    return {"starts": [m.start() for m in columns], "names": [m[0] for m in columns]}


def _slice_row(row: str, cols: _Columns) -> dict[str, str]:
    """Slice ``row`` into named columns using the header start positions.

    Each column extends from its own start to the next column's start (or the
    end of the line for the last column). Whitespace surrounding the value is
    stripped.
    """
    if len(cols["names"]) == 6:
        return _extended_row(row, cols)
    out: dict[str, str] = {}
    starts = cols["starts"]
    names = cols["names"]
    for idx, name in enumerate(names):
        start = starts[idx]
        end = starts[idx + 1] if idx + 1 < len(starts) else len(row)
        out[name] = row[start:end].strip()
    return out


def _extended_row(row: str, cols: _Columns) -> dict[str, str]:
    """Allow wide names to push the next column right without splitting them."""
    values = report_cells(row, cols["starts"])
    out = dict(zip(cols["names"], values, strict=True))
    if "Probe Count" in out:
        if not INTERFACE_NAME_RE.fullmatch(out["Interface"]):
            raise ValueError(f"Invalid MKA interface row: {row}")
        for name in ("Inherited", "Key-Server"):
            if not is_placeholder(out[name]) and out[name].lower() not in {"yes", "no"}:
                raise ValueError(f"Invalid MKA {name}: {row}")
        counter_value(out["Probe Count"], row)
    else:
        counter_value(out["Port-ID"], row)
        counter_value(out["MACsec-Peers"], row)
    return {k: v for k, v in out.items() if not is_placeholder(v)}


class _Acc:
    """Stream-state accumulator for ``show mka sessions`` output."""

    __slots__ = (
        "extended",
        "top_cols",
        "bottom_cols",
        "pending_top",
        "totals",
        "sessions",
    )

    def __init__(self, *, extended: bool) -> None:
        self.extended = extended
        self.top_cols: _Columns | None = None
        self.bottom_cols: _Columns | None = None
        # Row 1 of a pending session, awaiting its row 2 (Port-ID line).
        self.pending_top: dict[str, str] | None = None
        self.totals: dict[str, int] = {}
        self.sessions: dict[str, dict[str, MkaSessionEntry]] = {}

    def feed(self, raw: str) -> None:
        """Consume one raw input line."""
        if self._maybe_totals(raw):
            return
        if self._maybe_header(raw):
            return
        if _SEP_RE.match(raw):
            return
        if not raw.strip():
            return
        if self.top_cols is None or self.bottom_cols is None:
            if self.extended:
                raise ValueError(f"Unexpected MKA row: {raw}")
            return
        if self.pending_top is None:
            self.pending_top = _slice_row(raw, self.top_cols)
        else:
            bottom = _slice_row(raw, self.bottom_cols)
            self._commit(self.pending_top, bottom)
            self.pending_top = None

    def _maybe_totals(self, raw: str) -> bool:
        line = raw.strip()
        for key, pat in (
            ("total_mka_sessions", _TOTAL_RE),
            ("secured_sessions", _SECURED_RE),
            ("pending_sessions", _PENDING_RE),
        ):
            m = pat.match(line)
            if m:
                if not m["value"].isdecimal():
                    return self.extended
                if self.extended:
                    add(self.totals, key, int(m["value"]), raw)
                else:
                    self.totals[key] = int(m["value"])
                return True
        return False

    def _maybe_header(self, raw: str) -> bool:
        if _HEADER_TOP_RE.match(raw):
            self.top_cols = _column_slices(raw)
            return True
        if _HEADER_BOTTOM_RE.match(raw):
            self.bottom_cols = _column_slices(raw)
            return True
        return False

    def _commit(self, top: dict[str, str], bottom: dict[str, str]) -> None:
        interface = top.get("Interface")
        if not interface:
            return
        canonical = canonical_interface_name(interface, os=OS.CISCO_IOSXE)
        fields = {
            "local_tx_sci": top.get("Local-TxSCI"),
            "policy_name": top.get("Policy-Name"),
            "inherited": top.get("Inherited"),
            "key_server": top.get("Key-Server"),
            "port_id": bottom.get("Port-ID"),
            "peer_rx_sci": bottom.get("Peer-RxSCI"),
            "macsec_peers": bottom.get("MACsec-Peers"),
            "status": bottom.get("Status"),
            "ckn": bottom.get("CKN"),
            "ca_type": bottom.get("CA-Type"),
        }
        entry = cast(MkaSessionEntry, {k: v for k, v in fields.items() if v})
        if "Probe Count" in top:
            entry["probe_count"] = int(top["Probe Count"])
        entry["interface"] = canonical
        port_id = entry.get("port_id", "")
        ports = self.sessions.setdefault(canonical, {})
        if port_id in ports:
            raise ValueError("Duplicate MKA virtual port on the same interface")
        ports[port_id] = entry


@register(
    OS.CISCO_IOSXE,
    rf"show mka sessions interface (?P<interface>{SELECTED_PORT})",
    doc_template="show mka sessions interface <interface>",
)
@register(OS.CISCO_IOSXE, "show mka sessions")
class ShowMkaSessionsParser(
    BaseParser[ShowMkaSessionsResult, "ShowMkaSessionsResultWithNulls"]
):
    """Parser for 'show mka sessions' command on Cisco IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MACSEC})

    @classmethod
    def parse(cls, output: str) -> ShowMkaSessionsResult:
        """Parse 'show mka sessions' output.

        Args:
            output: Raw CLI output.

        Returns:
            Parsed MKA session totals plus a ``sessions`` mapping keyed by
            canonical interface name.

        Raises:
            ValueError: If the output contains neither a recognized header
                block nor any parseable session rows.
        """
        rows = output.splitlines()
        header = next(
            (
                row
                for row in rows
                if _HEADER_TOP_RE.match(row) and "probe" in row.lower()
            ),
            None,
        )
        acc = _Acc(extended=header is not None)
        if header:
            rows = output_lines(output, r"mka sessions(?: interface .+)?")
            rows = list(port_lines(rows, 0, _column_slices(header)["starts"][1]))
        for raw in rows:
            acc.feed(raw)

        if acc.pending_top:
            raise ValueError(f"Incomplete MKA session: {acc.pending_top}")
        if not acc.sessions and acc.totals.get("total_mka_sessions") != 0:
            msg = "Output does not look like 'show mka sessions'"
            raise ValueError(msg)

        sessions: dict[str, MkaSessionEntry | MkaVirtualPorts] = {}
        for interface, ports in acc.sessions.items():
            if len(ports) == 1:
                sessions[interface] = next(iter(ports.values()))
            else:
                sessions[interface] = {"by_port": ports}
        return {**acc.totals, "sessions": sessions}
