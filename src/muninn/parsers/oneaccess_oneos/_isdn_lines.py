"""OneOS ISDN line fields shared with PRI port reports."""

from typing import TypedDict

from muninn.parsers.oneaccess_oneos._oneos_fields import fields


class LineStatus(TypedDict, total=False):
    """Physical and signaling state of a digital line."""

    physical_type: str
    protocol_descriptor: str
    linecode: str
    framing: str
    config_state: str
    loop_state: str
    layer_1_status: str
    ais: str
    los: str
    rai: str
    ais_occurrences: int
    los_occurrences: int
    rdi_occurrences: int
    rai_occurrences: int
    layer_2_status: str
    ces: int
    tei: int
    state: str
    tx_d_channel_frames: int
    rx_d_channel_frames: int


_LINE = {
    r"physical type\s+(.+)": ("physical_type",),
    r"protocol descriptor\s+(.+)": ("protocol_descriptor",),
    r"linecode\s+(.+)": ("linecode",),
    r"framing\s+(.+)": ("framing",),
    r"config state\s+(.+)": ("config_state",),
    r"loop state\s+(.+)": ("loop_state",),
    r"-?layer 1 status\s+(.+)": ("layer_1_status",),
    r"Alarm Indication Signal \(AIS\)\s+(.+)": ("ais",),
    r"Loss Off Signal \(LOS\)\s+(.+)": ("los",),
    r"Remote (?:Indication Signal|Alarm Indication) \(RAI\)\s+(.+)": ("rai",),
    r"pri AIS occurrence\(s\)\s+(\S+)": ("ais_occurrences",),
    r"pri LOS occurrence\(s\)\s+(\S+)": ("los_occurrences",),
    r"pri RDI occurrence\(s\)\s+(\S+)": ("rdi_occurrences",),
    r"pri RAI occurrence\(s\)\s+(\S+)": ("rai_occurrences",),
    r"-?layer 2 status\s+(.+)": ("layer_2_status",),
    r"ces[=:]\s*(\S+) ,\s*(?:tei=\s*)?(\S+) , (?:state= )?(.+)": (
        "ces",
        "tei",
        "state",
    ),
    r"(?:pri )?Tx frames on D channel\s+(\S+)": ("tx_d_channel_frames",),
    r"(?:pri )?Rx frames on D channel\s+(\S+)": ("rx_d_channel_frames",),
}


def line_status(rows: list[str]) -> dict:
    """Read line state, optional alarms, and D-channel counters."""
    numbers = dict.fromkeys(
        (
            "ais_occurrences",
            "los_occurrences",
            "rdi_occurrences",
            "rai_occurrences",
            "ces",
            "tei",
            "tx_d_channel_frames",
            "rx_d_channel_frames",
        ),
        int,
    )
    return fields(rows, _LINE, numbers)
