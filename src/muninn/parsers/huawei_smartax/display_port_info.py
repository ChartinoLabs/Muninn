"""Parse Huawei SmartAX display port info output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    FSP,
    Location,
    blocks,
    fields,
    insert,
    lines,
    match,
    number_or_word,
    port,
    yes_no,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_port_info import (
        DisplayPortInfoResultWithNulls,
    )

ChannelId = Annotated[str, SchemaDoc("PON channel number.")]


class Channel(TypedDict, total=False):
    """Channel type and online ONT limit."""

    channel_type: str
    online_ont_number_threshold: int | str


class PonPort(TypedDict, total=False):
    """Ranging, bandwidth, and administrative settings on a PON port."""

    min_distance_km: int
    max_distance_km: int
    max_guaranteed_bandwidth_kbps: int
    left_guaranteed_bandwidth_kbps: int
    t_conts: int
    autofind: str
    fec_check: str
    admin_state: str
    key_switching_interval_minutes: int
    pon_id_switch: str
    pon_id_identifier: str
    jumbo_frame_switch: str
    mtu_bytes: int
    surplus_bandwidth_assignment: str
    best_effort_bandwidth_assignment: str
    traffic_alarm_profile_id: int
    ont_online_power_threshold_dbm: float
    low_latency: bool
    multichannel_low_latency: str
    optical_module_work_mode: str
    channels: dict[ChannelId, Channel]


_PON_PORT_LABELS = {
    "Min distance(km)": "min_distance_km",
    "Max distance(km)": "max_distance_km",
    "Max guaranteed bandwidth(kbps)": "max_guaranteed_bandwidth_kbps",
    "Left guaranteed bandwidth(kbps)": "left_guaranteed_bandwidth_kbps",
    "Number of T-CONTs": "t_conts",
    "Autofind": "autofind",
    "FEC check": "fec_check",
    "Admin State": "admin_state",
    "ONT encryption key switching interval(m)": "key_switching_interval_minutes",
    "PON-ID switch": "pon_id_switch",
    "PON-ID identifier": "pon_id_identifier",
    "Jumbo frame switch": "jumbo_frame_switch",
    "Port MTU(bytes)": "mtu_bytes",
    "Surplus bandwidth assignment": "surplus_bandwidth_assignment",
    "Best-effort bandwidth assignment": "best_effort_bandwidth_assignment",
    "Traffic alarm-profile ID": "traffic_alarm_profile_id",
    "ONT online power threshold(dBm)": "ont_online_power_threshold_dbm",
    "Low-latency": "low_latency",
    "Multichannel low latency": "multichannel_low_latency",
    "Optical module work mode": "optical_module_work_mode",
}


class DisplayPortInfoResult(TypedDict):
    """PON ports by location."""

    ports: dict[Location, PonPort]


def _settings(rows: list[str]) -> list[str]:
    # Values are aligned in a separate column, without colons.
    result = []
    for row in rows:
        found = match(r"(.+?)(?:\s{2,}(.+))?", row)
        result.append(f"{found[1]}: {found[2] or ''}")
    return result


@register(OS.HUAWEI_SMARTAX, "display port info")
class DisplayPortInfoParser(
    BaseParser[DisplayPortInfoResult, "DisplayPortInfoResultWithNulls"]
):
    """Parse display port info."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> DisplayPortInfoResult:
        """Read the reported port info data."""
        rows = lines(output)
        location = match(rf"F/S/P\s+({FSP})", rows[0])[1]
        start = next(
            (i for i, row in enumerate(rows) if row.startswith("Channel ")), len(rows)
        )
        data = fields(
            _settings(rows[1:start]),
            _PON_PORT_LABELS,
            min_distance_km=int,
            max_distance_km=int,
            max_guaranteed_bandwidth_kbps=int,
            left_guaranteed_bandwidth_kbps=int,
            t_conts=int,
            key_switching_interval_minutes=int,
            mtu_bytes=int,
            traffic_alarm_profile_id=int,
            ont_online_power_threshold_dbm=float,
            low_latency=yes_no,
        )
        channels: dict[str, Channel] = {}
        if start < len(rows):
            for header, body in blocks(rows[start:], r"Channel (\d+) Information"):
                channel = fields(
                    _settings(body),
                    {
                        "Channel Type": "channel_type",
                        "Online ONT number threshold": "online_ont_number_threshold",
                    },
                    online_ont_number_threshold=number_or_word,
                )
                if not channel:
                    raise ValueError(f"Missing channel details: {header[0]}")
                insert(channels, header[1], cast(Channel, channel), header[0])
            data["channels"] = channels
        if not data:
            raise ValueError(f"Missing port information: {rows[0]}")
        return {"ports": {port(location): cast(PonPort, data)}}
