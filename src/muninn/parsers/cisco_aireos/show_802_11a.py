"""Parse 'show 802.11a' on Cisco AireOS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import (
    Field,
    dotted,
    lines,
    match,
    present,
    put,
    sections,
    settings,
    subsections,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_802_11a import Show80211aResultWithNulls


Rate = Annotated[str, SchemaDoc("802.11a rate label, including the M suffix.")]
Mcs = Annotated[str, SchemaDoc("MCS number or range.")]
Nss = Annotated[str, SchemaDoc("Number of spatial streams.")]
Priority = Annotated[str, SchemaDoc("Transmit priority.")]


class Ampdu(TypedDict, total=False):
    """A-MPDU transmit settings."""

    aggregation_scheduler: str
    frame_burst: str
    realtime_timeout: int
    non_realtime_timeout: int
    priorities: dict[Priority, str]


class Status(TypedDict, total=False):
    """802.11n aggregation and guard interval."""

    a_msdu_max_subframes: int
    a_msdu_max_length: str
    rifs_rx: str
    guard_interval: str
    a_mpdu_tx: Ampdu
    a_msdu_tx: dict[Priority, str]


class Voice(TypedDict, total=False):
    """Voice access category."""

    voice_ac_admission_control_acm: str
    voice_stream_size: int
    voice_max_streams: int
    voice_max_rf_bandwidth: int
    voice_reserved_roaming_bandwidth: int
    voice_cac_method: str
    voice_tspec_inactivity_timeout: str


class Video(TypedDict, total=False):
    """Video access category."""

    video_ac_admission_control_acm: str
    video_max_rf_bandwidth: int
    video_reserved_roaming_bandwidth: int
    video_load_based_cac_mode: str
    video_cac_method: str


class SipVoice(TypedDict, total=False):
    """SIP voice configuration."""

    sip_based_cac: str
    sip_codec_type: str
    sip_call_bandwidth: int
    sip_call_bandwidth_sample_size: int


class SipVideo(TypedDict, total=False):
    """SIP video configuration."""

    sip_based_cac: str


class AdmissionControl(TypedDict, total=False):
    """Call admission control by access category."""

    voice_ac: Voice
    video_ac: Video
    sip_voice: SipVoice
    sip_video: SipVideo
    best_effort_ac_admission_control_acm: str
    background_ac_admission_control_acm: str


class Show80211aResult(TypedDict, total=False):
    """802.11a radio settings, rates, and call admission control."""

    dot11a_network: str
    dot11ac_support: str
    dot11n_support: str
    dot11a_low_band: str
    dot11a_mid_band: str
    dot11a_high_band: str
    beacon_interval: int
    cf_pollable_mandatory: str
    cf_poll_request_mandatory: str
    cfp_period: int
    cfp_maximum_duration: int
    default_channel: int
    default_tx_power_level: int
    dtpc_status: str
    fragmentation_threshold: int
    rssi_low_check: str
    rssi_threshold: int
    ti_threshold: int
    legacy_tx_beamforming_setting: str
    traffic_stream_metrics_status: str
    expedited_bw_request_status: str
    world_mode: str
    dfs_peakdetect: str
    edca_profile_type: str
    voice_mac_optimization_status: str
    maximum_number_of_clients_per_ap_radio: int
    operational_rates: dict[Rate, str]
    dot11n_mcs_settings: dict[Mcs, str]
    dot11ac_mcs_settings: dict[Nss, dict[Mcs, str]]
    dot11n_status: Status
    call_admission_control: AdmissionControl


_LABELS: dict[str, Field] = {
    "802.11a Network": "dot11a_network",
    "11acSupport": "dot11ac_support",
    "11nSupport": "dot11n_support",
    "802.11a Low Band": "dot11a_low_band",
    "802.11a Mid Band": "dot11a_mid_band",
    "802.11a High Band": "dot11a_high_band",
    "Beacon Interval": ("beacon_interval", int),
    "CF Pollable mandatory": "cf_pollable_mandatory",
    "CF Poll Request mandatory": "cf_poll_request_mandatory",
    "CFP Period": ("cfp_period", int),
    "CFP Maximum Duration": ("cfp_maximum_duration", int),
    "Default Channel": ("default_channel", int),
    "Default Tx Power Level": ("default_tx_power_level", int),
    "DTPC Status": "dtpc_status",
    "Fragmentation Threshold": ("fragmentation_threshold", int),
    "RSSI Low Check": "rssi_low_check",
    "RSSI Threshold": ("rssi_threshold", int),
    "TI Threshold": ("ti_threshold", int),
    "Legacy Tx Beamforming setting": "legacy_tx_beamforming_setting",
    "Traffic Stream Metrics Status": "traffic_stream_metrics_status",
    "Expedited BW Request Status": "expedited_bw_request_status",
    "World Mode": "world_mode",
    "dfs-peakdetect": "dfs_peakdetect",
    "EDCA profile type": "edca_profile_type",
    "Voice MAC optimization status": "voice_mac_optimization_status",
    "Maximum Number of Clients per AP Radio": (
        "maximum_number_of_clients_per_ap_radio",
        int,
    ),
}
_STATUS: dict[str, Field] = {
    "A-MSDU Max Subframes": ("a_msdu_max_subframes", int),
    "A-MSDU MAX Length": "a_msdu_max_length",
    "Rifs Rx": "rifs_rx",
    "Guard Interval": "guard_interval",
}
_AMPDU: dict[str, Field] = {
    "Aggregation scheduler": "aggregation_scheduler",
    "Frame Burst": "frame_burst",
    "Realtime Timeout": ("realtime_timeout", int),
    "Non Realtime Timeout": ("non_realtime_timeout", int),
}
_VOICE: dict[str, Field] = {
    "Voice AC - Admission control (ACM)": "voice_ac_admission_control_acm",
    "Voice Stream-Size": ("voice_stream_size", int),
    "Voice Max-Streams": ("voice_max_streams", int),
    "Voice max RF bandwidth": ("voice_max_rf_bandwidth", int),
    "Voice reserved roaming bandwidth": ("voice_reserved_roaming_bandwidth", int),
    "Voice CAC Method": "voice_cac_method",
    "Voice tspec inactivity timeout": "voice_tspec_inactivity_timeout",
}
_VIDEO: dict[str, Field] = {
    "Video AC - Admission control (ACM)": "video_ac_admission_control_acm",
    "Video max RF bandwidth": ("video_max_rf_bandwidth", int),
    "Video reserved roaming bandwidth": ("video_reserved_roaming_bandwidth", int),
    "Video load-based CAC mode": "video_load_based_cac_mode",
    "Video CAC Method": "video_cac_method",
}
_SIP_VOICE: dict[str, Field] = {
    "SIP based CAC": "sip_based_cac",
    "SIP Codec Type": "sip_codec_type",
    "SIP call bandwidth": ("sip_call_bandwidth", int),
    "SIP call bandwith sample-size": ("sip_call_bandwidth_sample_size", int),
}
_SIP_VIDEO: dict[str, Field] = {"SIP based CAC": "sip_based_cac"}
_ACM: dict[str, Field] = {
    "Best-effort AC - Admission control (ACM)": "best_effort_ac_admission_control_acm",
    "Background AC - Admission control (ACM)": "background_ac_admission_control_acm",
}

_CAC = "Call Admission Control (CAC) configuration"
_CATEGORIES = {
    "Voice AC:": ("voice_ac", _VOICE),
    "Video AC:": ("video_ac", _VIDEO),
    "CAC SIP-Voice configuration": ("sip_voice", _SIP_VOICE),
    "CAC SIP-Video Configuration": ("sip_video", _SIP_VIDEO),
}
_RATES = {
    "802.11a Operational Rates": ("operational_rates", r"802\.11a (\d+M) Rate"),
    "802.11n MCS Settings:": ("dot11n_mcs_settings", r"MCS (\d+)"),
    "802.11ac MCS Settings:": ("dot11ac_mcs_settings", r"Nss=(\d+): MCS (\d+-\d+)"),
}


def _indexed(rows: list[str], pattern: str) -> dict:
    values: dict = {}
    for row in rows:
        label, value = dotted(row)
        indices = match(pattern, label).groups()
        if present(value):
            target = values.setdefault(indices[0], {}) if len(indices) == 2 else values
            put(target, indices[-1], value, row)
    return values


def _status(rows: list[str]) -> dict:
    groups = subsections(rows, {"A-MPDU Tx:", "A-MSDU Tx:"})
    result = settings(groups[""], _STATUS)
    if "A-MPDU Tx:" in groups:
        priority = []
        other = []
        for row in groups["A-MPDU Tx:"]:
            (priority if row.strip().startswith("Priority ") else other).append(row)
        block = settings(other, _AMPDU)
        if values := _indexed(priority, r"Priority (\d+)"):
            block["priorities"] = values
        if block:
            result["a_mpdu_tx"] = block
    if msdu := _indexed(groups.get("A-MSDU Tx:", []), r"Priority (\d+)"):
        result["a_msdu_tx"] = msdu
    return result


def _admission(rows: list[str]) -> tuple[dict, list[str]]:
    # Best-effort and background are independent access categories, even
    # when their fields immediately follow the SIP video configuration.
    acm = []
    categories = []
    for row in rows:
        (acm if ".." in row and dotted(row)[0] in _ACM else categories).append(row)
    groups = subsections(categories, set(_CATEGORIES))
    other = groups.pop("")
    result = settings(acm, _ACM)
    for title, entries in groups.items():
        key, labels = _CATEGORIES[title]
        if values := settings(entries, labels):
            result[key] = values
    return result, other


@register(OS.CISCO_AIREOS, "show 802.11a")
class Show80211aParser(BaseParser[Show80211aResult, "Show80211aResultWithNulls"]):
    """Parse 'show 802.11a'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> Show80211aResult:
        """Separate operational rates, modulation schemes, aggregation, and CAC."""
        parts = sections(lines(output), {_CAC})
        groups = subsections(parts[""], set(_RATES) | {"802.11n Status:"})
        admission, tail = _admission(parts.get(_CAC, []))
        result = settings(groups.pop("") + tail, _LABELS)
        if admission:
            result["call_admission_control"] = admission
        if status := _status(groups.pop("802.11n Status:", [])):
            result["dot11n_status"] = status
        for title, rows in groups.items():
            key, pattern = _RATES[title]
            if values := _indexed(rows, pattern):
                result[key] = values
        if not result:
            raise ValueError("Missing radio settings")
        return cast(Show80211aResult, result)
