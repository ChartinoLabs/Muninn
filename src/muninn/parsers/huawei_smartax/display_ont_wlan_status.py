"""Parse Huawei SmartAX display ont wlan-status output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    MAC,
    WAIT,
    MacAddress,
    SsidIndex,
    blocks,
    fields,
    insert,
    lines,
    match,
    number_or_word,
    present,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_ont_wlan_status import (
        DisplayOntWlanStatusResultWithNulls,
    )

ApId = Annotated[str, SchemaDoc("Access point ID.")]
ChannelNumber = Annotated[str, SchemaDoc("Radio channel number.")]


class Channel(TypedDict, total=False):
    """Nearby AP count and channel interference."""

    ap_number: int
    interference_degree: int


_CHANNEL_LABELS = {
    "AP Number": "ap_number",
    "Interference degree": "interference_degree",
}


class Statistics(TypedDict, total=False):
    """Packet statistics and quality per SSID."""

    ssid: str
    sent_packets: int
    sent_error_packets: int
    sent_discard_packets: int
    received_packets: int
    received_error_packets: int
    received_discard_packets: int
    transmission_quality_level: str


_STATISTICS_LABELS = {
    "SSID": "ssid",
    "Sent Packets": "sent_packets",
    "Sent Error Packets": "sent_error_packets",
    "Sent Discard Packets": "sent_discard_packets",
    "Received Packets": "received_packets",
    "Received Error Packets": "received_error_packets",
    "Received Discard Packets": "received_discard_packets",
    "Transmission Quality Level": "transmission_quality_level",
}


class Station(TypedDict, total=False):
    """Station readings with units only where the CLI prints them."""

    ssid: str
    tx_rate: int | str
    rx_rate: int | str
    rssi: int
    snr: int
    tx_rate_mbps: int | str
    rx_rate_mbps: int | str
    rssi_dbm: int
    snr_db: int
    signal_quality_level: str


_STATION_LABELS = {
    "SSID": "ssid",
    "TxRate": "tx_rate",
    "RxRate": "rx_rate",
    "RSSI": "rssi",
    "SNR": "snr",
    "TxRate(Mbps)": "tx_rate_mbps",
    "RxRate(Mbps)": "rx_rate_mbps",
    "RSSI(dBm)": "rssi_dbm",
    "SNR(dB)": "snr_db",
    "Signal Quality Level": "signal_quality_level",
}


class AccessPoint(TypedDict, total=False):
    """Reported channel, SSID and station sections."""

    channels: dict[ChannelNumber, Channel]
    ssids: dict[SsidIndex, Statistics]
    stations: dict[SsidIndex, dict[MacAddress, Station]]


class DisplayOntWlanStatusResult(TypedDict):
    """Wireless status per AP."""

    access_points: dict[ApId, AccessPoint]


_AP = r"AP ID\s*:\s*(\S+)"
_SECTION = r"(Channel Information|Statistics of SSID|STA Information):"


def _channels(aps: dict[str, AccessPoint], rows: list[str]) -> None:
    for header, body in blocks(rows, r"Channel Num\s*:\s*(\d+)"):
        if len(body) < 2:
            raise ValueError(f"Missing channel details: {header[0]}")
        ap = match(_AP, body[0])[1]
        if not present(ap):
            raise ValueError(f"Missing AP ID: {body[0]}")
        data = fields(body[1:], _CHANNEL_LABELS, ap_number=int, interference_degree=int)
        channels = aps.setdefault(ap, AccessPoint()).setdefault("channels", {})
        insert(channels, header[1], cast(Channel, data), header[0])


def _station(ap: AccessPoint, index: str, rows: list[str]) -> None:
    position = 0 if rows[0].startswith("STA Mac Address") else 1
    mac = match(rf"STA Mac Address\s*:\s*({MAC})", rows.pop(position))
    data = fields(
        rows,
        _STATION_LABELS,
        tx_rate=number_or_word,
        rx_rate=number_or_word,
        rssi=int,
        snr=int,
        tx_rate_mbps=number_or_word,
        rx_rate_mbps=number_or_word,
        rssi_dbm=int,
        snr_db=int,
    )
    stations = ap.setdefault("stations", {}).setdefault(index, {})
    insert(stations, mac[1], cast(Station, data), mac[0])


def _ssids(aps: dict[str, AccessPoint], rows: list[str], section: str) -> None:
    for header, body in blocks(rows, _AP):
        if len(body) < 2 or not present(header[1]):
            raise ValueError(f"Missing AP or SSID information: {header[0]}")
        ap = aps.setdefault(header[1], AccessPoint())
        index = match(r"SSID Index\s*:\s*(\d+)", body[0])[1]
        if section == "STA Information":
            if len(body) < 3:
                raise ValueError(f"Incomplete STA information: {body}")
            _station(ap, index, body[1:])
        else:
            data = fields(
                body[1:],
                _STATISTICS_LABELS,
                sent_packets=int,
                sent_error_packets=int,
                sent_discard_packets=int,
                received_packets=int,
                received_error_packets=int,
                received_discard_packets=int,
            )
            insert(ap.setdefault("ssids", {}), index, cast(Statistics, data), body[0])


@register(
    OS.HUAWEI_SMARTAX,
    r"display ont wlan-status (?P<port>\d+) (?P<ont>\d+)",
    doc_template="display ont wlan-status <port> <ont>",
)
class DisplayOntWlanStatusParser(
    BaseParser[DisplayOntWlanStatusResult, "DisplayOntWlanStatusResultWithNulls"]
):
    """Parse display ont wlan-status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> DisplayOntWlanStatusResult:
        """Read the reported ont wlan status data."""
        aps: dict[str, AccessPoint] = {}
        for header, body in blocks(lines(output, WAIT), _SECTION):
            if header[1] == "Channel Information":
                _channels(aps, body)
            else:
                _ssids(aps, body, header[1])
        return {"access_points": aps}
