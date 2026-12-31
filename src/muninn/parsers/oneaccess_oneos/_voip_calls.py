"""Call legs and optional media statistics in OneOS VoIP reports."""

from typing import Annotated, Required, TypedDict, cast

from muninn.parsers.oneaccess_oneos._oneos_fields import (
    blocks,
    fields,
    insert,
    lines,
    port,
    present,
    require,
)
from muninn.schema import SchemaDoc

CallId = Annotated[str, SchemaDoc("VoIP call ID, reusable across calls.")]
CallReference = Annotated[
    str, SchemaDoc("Parenthesized identifier following the call ID.")
]


class Call(TypedDict, total=False):
    """Signaling and media data for one call."""

    number: Required[int]
    origin: Required[str]
    destination: Required[str]
    local_port: Required[str]
    remote_voip: Required[str]
    transport: Required[str]
    state: str
    calling_number: str
    called_number: str
    setup_time: str
    connexion_time: str
    b_channel: str
    disconnected_by: str
    disconnect_endpoint: str
    disconnect_transport: str
    cause_code: int
    cause: str
    call_duration: str
    pdd_duration_ms: int
    advice_of_charge: str
    call_priority: int
    rtp_timestamp: str
    rtp_source_ip: str
    rtp_source_port: int
    rtp_destination_ip: str
    rtp_destination_port: int
    rtp_state: str
    play_time: str
    tx_coder: str
    tx_interval_ms: int
    rx_coder: str
    rx_packets: int
    tx_packets: int
    rx_lost_discarded: int
    tx_lost_discarded: int
    excessive_jitter_events: int
    mos_cq: float
    mos_lq: float
    erl_db: int
    acom_db: int


_HEADER = r"(\d+) - Call from (.+), to (.+) call-id: (\d+) \((\d+)\)(?: (.+))?"
_FIELDS = {
    r"calling :\s*([^,]*), called :\s*(.*)": ("calling_number", "called_number"),
    r"setup time:\s+(.+)": ("setup_time",),
    r"connexion time:\s+(.+)": ("connexion_time",),
    r"B channel \(from B1\.\.\) : (.+)": ("b_channel",),
    r"disconnected by (.+?): (\S+)(?:\s+\((.+)\))? cause :\((\S+)\)\[(.+)\]": (
        "disconnected_by",
        "disconnect_endpoint",
        "disconnect_transport",
        "cause_code",
        "cause",
    ),
    r"call duration: (.+)": ("call_duration",),
    r"PDD duration: (\S+)(?: msec)?": ("pdd_duration_ms",),
    r"advice-of-charge: (.+)": ("advice_of_charge",),
    r"call priority: (\S+)": ("call_priority",),
    r"(\d+/\d+/\d+ \d+h\d+m\d+s)": ("rtp_timestamp",),
    r"RTP Source ip :(\S+) rtp:(\S+) /Dest ip :(\S+) rtp:(\S+)(?: \((.+)\))?": (
        "rtp_source_ip",
        "rtp_source_port",
        "rtp_destination_ip",
        "rtp_destination_port",
        "rtp_state",
    ),
    r"Play time \(voice\) : (.+)": ("play_time",),
    r"Tx Coder : (.+) / (\S+) ms ; Rx Coder : (.+)": (
        "tx_coder",
        "tx_interval_ms",
        "rx_coder",
    ),
    r"RTP Packets RX / TX : (\S+) / (\S+)": ("rx_packets", "tx_packets"),
    r"RTP Packet lost&discarded RX / TX \(RTCP reported\) : (\S+) / (\S+)": (
        "rx_lost_discarded",
        "tx_lost_discarded",
    ),
    r"Number of Excessive Jitter events : (\S+)": ("excessive_jitter_events",),
    r"MOS-CQ / MOS-LQ\s+: (\S+) / (\S+)": ("mos_cq", "mos_lq"),
    r"ERL\s+: (\S+) dB": ("erl_db",),
    r"ACOM\s+: (\S+) dB": ("acom_db",),
}
_CONVERT = {
    "mos_cq": float,
    "mos_lq": float,
    **dict.fromkeys(
        (
            "cause_code",
            "pdd_duration_ms",
            "call_priority",
            "rtp_source_port",
            "rtp_destination_port",
            "tx_interval_ms",
            "rx_packets",
            "tx_packets",
            "rx_lost_discarded",
            "tx_lost_discarded",
            "excessive_jitter_events",
            "erl_db",
            "acom_db",
        ),
        int,
    ),
}


def calls(output: str, command: str) -> dict[str, dict[str, Call]]:
    """Nest reused IDs by the second identifier on the same heading."""
    result: dict[str, dict[str, Call]] = {}
    for head, rows in blocks(lines(output, command), _HEADER):
        entry = fields(rows, _FIELDS, _CONVERT)
        entry["number"] = int(head[1])
        for key, endpoint in (("origin", head[2]), ("destination", head[3])):
            kind, _, value = endpoint.partition(": ")
            entry[key] = kind
            if kind == "local port":
                insert(
                    entry, "local_port", port(require(r"\d+/\d+", value)[0]), head[0]
                )
            else:
                m = require(r"remote voip: (\S+)\s+\((.+)\)", endpoint)
                insert(entry, "remote_voip", m[1], head[0])
                entry["transport"] = m[2]
        if present(head[6]):
            entry["state"] = head[6]
        if (
            entry.get("disconnected_by") == "local port"
            and "disconnect_endpoint" in entry
        ):
            entry["disconnect_endpoint"] = port(entry["disconnect_endpoint"])
        insert(result.setdefault(head[4], {}), head[5], cast(Call, entry), head[0])
    return result
