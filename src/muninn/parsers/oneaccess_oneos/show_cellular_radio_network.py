"""Parse OneAccess OneOS 'show cellular-radio network' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    blocks,
    insert,
    labeled,
    lines,
    read_fields,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_cellular_radio_network import (
        ShowCellularRadioNetworkResultWithNulls,
    )


class Statistics(TypedDict):
    """Modem reset counters."""

    loss_of_registration_resets: NotRequired[int]
    failed_initial_registration_resets: NotRequired[int]
    hardware_resets: NotRequired[int]
    unknown_resets: NotRequired[int]
    toggle_w_disable: NotRequired[int]


class Details(TypedDict):
    """Network and cell identifiers."""

    lac: NotRequired[str]
    cell_id: NotRequired[str]
    tac: NotRequired[str]
    plmn: NotRequired[str]


class ShowCellularRadioNetworkResult(TypedDict):
    """Radio signal, registration, and reset statistics."""

    operator: NotRequired[str]
    signal_strength: NotRequired[str]
    total_ec_io: NotRequired[str]
    rssi_dbm: NotRequired[int]
    rsrq_db: NotRequired[int]
    rsrp_dbm: NotRequired[int]
    snr_db: NotRequired[int]
    radio_access_technology: NotRequired[str]
    circuit_switched_register_state: NotRequired[str]
    packet_switched_attach_state: NotRequired[str]
    statistics: NotRequired[Statistics]
    details: NotRequired[Details]


_SIGNAL = {
    r"Current selected operator\s*:\s*(.+)": ("operator",),
    r"Signal strength\s*:\s*(.+)": ("signal_strength",),
    r"Total Ec/Io\s*:\s*(.+)": ("total_ec_io",),
    r"RSSI\s*:\s*(.+?)(?: dBm)?": ("rssi_dbm",),
    r"RSRQ\s*:\s*(.+?)(?: dB)?": ("rsrq_db",),
    r"RSRP\s*:\s*(.+?)(?: dBm)?": ("rsrp_dbm",),
    r"SNR\s*:\s*(.+?)(?: dB)?": ("snr_db",),
    r"Current radio access technology\s*:\s*(.+)": ("radio_access_technology",),
    r"Circuit-switched register state\s*:\s*(.+)": ("circuit_switched_register_state",),
    r"Packet-switched attach state\s*:\s*(.+)": ("packet_switched_attach_state",),
}
_STATS = {
    "Reset on loss of GPRS registration": "loss_of_registration_resets",
    "Reset on loss of registration": "loss_of_registration_resets",
    "Reset on failed initial registration": "failed_initial_registration_resets",
    "Hardware reset of modem": "hardware_resets",
    "Unknown reset of modem": "unknown_resets",
    "Toggle w_disable of modem": "toggle_w_disable",
}
_DETAILS = {
    "Location Area Code (LAC)": "lac",
    "Cell ID": "cell_id",
    "Tracking Area Code (TAC)": "tac",
    "Current Public Land Mobile Network (PLMN = MCC+MNC)": "plmn",
    "Public Land Mobile Network (PLMN = MCC+MNC)": "plmn",
}


@register(OS.ONEACCESS_ONEOS, "show cellular-radio network")
class ShowCellularRadioNetworkParser(
    BaseParser[
        ShowCellularRadioNetworkResult, "ShowCellularRadioNetworkResultWithNulls"
    ]
):
    """Parse 'show cellular-radio network'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowCellularRadioNetworkResult:
        """Read radio signal, registration, and reset statistics."""
        rows = lines(output, cls.command)
        result: dict = {}
        while rows and rows[0] not in ("Statistics:", "Details:"):
            read_fields(
                result,
                rows.pop(0),
                _SIGNAL,
                dict.fromkeys(("rssi_dbm", "rsrq_db", "rsrp_dbm", "snr_db"), int),
            )
        if rows:
            for head, data in blocks(rows, r"(Statistics|Details):"):
                if head[1] == "Statistics":
                    entry = labeled(data, _STATS, dict.fromkeys(_STATS.values(), int))
                else:
                    entry = labeled(data, _DETAILS)
                if entry:
                    insert(result, head[1].lower(), entry, head[0])
        return cast(ShowCellularRadioNetworkResult, result)
