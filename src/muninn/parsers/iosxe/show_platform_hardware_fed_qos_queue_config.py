"""Parse IOS-XE FED QoS queue config output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER, TimedHeader, timed_header
from muninn.parsers.iosxe._fed_qos import (
    HEX,
    YES_NO,
    QueueId,
    fields,
    interface,
    numbers,
    report,
    values,
)
from muninn.parsers.iosxe._fields import CELL, add, is_placeholder
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_qos_queue_config import (
        ShowPlatformHardwareFedQosQueueConfigResultWithNulls,
    )


ProfileId = Annotated[str, SchemaDoc("Profile object ID, decimal and hexadecimal.")]


class Red(TypedDict, total=False):
    """RED settings for one color."""

    minimum: int
    maximum: int
    minimum_hbm_blocks: int
    maximum_hbm_blocks: int
    maximum_probability: int


class UserConfig(TypedDict, total=False):
    """Configured limit and RED parameters."""

    q_limit_bytes: int
    q_limit_hbm_blocks: int
    q_limit_blocks: int
    red_ema_coefficient: float
    red_green: Red
    red_yellow: Red


class Hardware(TypedDict, total=False):
    """Programmed drop thresholds and probabilities."""

    red_ema_coefficient: float
    red_action: str
    red_drop_thresholds: list[int]
    red_drop_probabilities_green: list[float]
    red_drop_probabilities_yellow: list[float]
    hbm_free_thresholds: list[int]
    hbm_voq_age_thresholds: list[int]
    hbm_voq_thresholds: list[int]


class Profile(TypedDict, total=False):
    """VOQ profile and its associated offsets."""

    device_id: str
    cgm_type: str
    reference_count: int
    is_reserved: bool
    for_speeds: int
    associated_voq_offsets: list[int]
    hbm_enabled: str
    hbm_block_size: int
    q_block_size: int
    red_enabled: str
    fcn_enabled: str
    queue_user_config: UserConfig
    queue_hw_values: Hardware


class VoqConfig(TypedDict):
    """Interface and VOQ set details with optional profiles."""

    interface: str
    interface_id: str
    voq_oid: str
    voq_set_size: NotRequired[int]
    base_voq_id: str
    base_vsc_ids: list[str]
    voq_state: NotRequired[str]
    voq_flush: NotRequired[str]
    is_empty: NotRequired[bool]
    profiles: NotRequired[dict[ProfileId, Profile]]


class BufferConfig(TypedDict, total=False):
    """DTS and the two values printed under each limit heading."""

    dts: int
    hardmax: list[int]
    softmax: list[int]
    port_s_min: list[int]
    glbl_s_min: list[int]
    port_st_end: list[int]
    q_enable: str


class Shaping(TypedDict, total=False):
    """Port or queue priority and shaping settings."""

    priority: int
    shaped_shared: str
    weight: int
    shaping_step: int
    sharped_weight: int


class Thresholds(TypedDict, total=False):
    """Weights and limits for all three thresholds."""

    weight0: int
    max_th0: int
    min_th0: int
    weight1: int
    max_th1: int
    min_th1: int
    weight2: int
    max_th2: int
    min_th2: int


class PortConfig(TimedHeader):
    """Hardware port and queue configuration."""

    asic: str
    core: str
    data_port: str
    gpn: str
    link_speed: str
    afd: NotRequired[str]
    flat_afd: NotRequired[str]
    qos_map: NotRequired[str]
    hw_queues_start: str
    hw_queues_end: str
    drain_fast: NotRequired[str]
    port_soft_start: list[int]
    buffer_sharing: NotRequired[str]
    buffers: dict[QueueId, BufferConfig]
    shaping: dict[QueueId, Shaping]
    port_shaping: Shaping
    thresholds: dict[QueueId, Thresholds]


ShowPlatformHardwareFedQosQueueConfigResult = VoqConfig | PortConfig


def _red(lines: Lines, color: str) -> Red:
    lines.expect(f"RED {color} :")
    settings: dict[str, int] = {}
    for label, key in (("(?:Minimum|Minium)", "minimum"), ("Maximum", "maximum")):
        row = lines.expect(rf"{label}(\(HBM BLOCKS\))? ?: ({CELL})")
        if row[1]:
            key += "_hbm_blocks"
        settings.update(numbers(row[0], key, [row[2]]))
    prob = lines.expect(rf"Maximum Probability ?: ({CELL})")
    settings.update(numbers(prob[0], "maximum_probability", [prob[1]]))
    return cast(Red, settings)


def _coefficient(lines: Lines) -> dict[str, float]:
    if value := lines.value(r"RED EMA Coefficient : (.+)"):
        if not re.fullmatch(r"\d+(?:\.\d+)?", value):
            raise ValueError(f"Invalid RED EMA Coefficient : {value}")
        return {"red_ema_coefficient": float(value)}
    return {}


def _user(lines: Lines) -> UserConfig:
    row = lines.expect(rf"Q-Limit\((Bytes|HBM Blocks|Blocks) ?\) : ({NUMBER})")
    key = "q_limit_" + row[1].lower().replace(" ", "_")
    result = UserConfig(**numbers(row[0], key, [row[2]]), **_coefficient(lines))
    if lines.next_line == "RED Green :":
        result["red_green"] = _red(lines, "Green")
    if lines.next_line == "RED Yellow :":
        result["red_yellow"] = _red(lines, "Yellow")
    return result


def _hardware(lines: Lines) -> Hardware:
    hw = Hardware(
        **_coefficient(lines),
        **fields(lines, {"RED Action": "red_action"}),
    )
    data: dict[str, object] = {}
    for label, key in (
        ("RED Drop thresholds", "red_drop_thresholds"),
        ("RED Drop Probabilities[Green]", "red_drop_probabilities_green"),
        ("RED Drop Probabilities[Yellow]", "red_drop_probabilities_yellow"),
        ("HBM Free Thresholds", "hbm_free_thresholds"),
        ("HBM VOQ Age Thresholds", "hbm_voq_age_thresholds"),
        ("HBM VOQ Thresholds", "hbm_voq_thresholds"),
    ):
        row = lines.take(re.escape(label) + " :(?: (.+))?")
        if not row or not row[1] or is_placeholder(row[1]):
            continue
        cells = row[1].rstrip(",").split(", ")
        try:
            data[key] = (
                [float(v) for v in cells]
                if "Probabilities" in label
                else [int(v) for v in cells]
            )
        except ValueError as exc:
            raise ValueError(f"Invalid hardware settings: {row[0]}") from exc
    return {**hw, **data}


def _profile(lines: Lines) -> Profile:
    data = fields(
        lines,
        {
            "Device ID": "device_id",
            "CGM Type": "cgm_type",
            "Profile reference count": "reference_count",
            "Is Reserved": "is_reserved",
            "For speeds": "for_speeds",
        },
        "reference_count for_speeds",
        flags={"is_reserved": YES_NO},
    )
    if offsets := lines.value(
        rf"Associated VOQ Offsets : (\d+(?:, \d+)*|{PLACEHOLDER})"
    ):
        data["associated_voq_offsets"] = [int(v) for v in offsets.split(", ")]
    data.update(
        fields(
            lines,
            {
                "HBM Enabled": "hbm_enabled",
                "HBM Block Size": "hbm_block_size",
                "Q Block Size": "q_block_size",
                "RED Enabled": "red_enabled",
                "FCN Enabled": "fcn_enabled",
            },
            "hbm_block_size q_block_size",
        )
    )
    profile = cast(Profile, data)
    if lines.take("Queue User Config :"):
        profile["queue_user_config"] = _user(lines)
    if lines.take("Queue H/W Values :"):
        profile["queue_hw_values"] = _hardware(lines)
    return profile


def _voq(lines: Lines) -> VoqConfig:
    h = lines.expect(rf"Interface : (\S+) \(({HEX})\)")
    result = VoqConfig(
        interface=interface(h[1]),
        interface_id=h[2],
        voq_oid=lines.expect(rf"VOQ OID : (\d+\({HEX}\))")[1],
        **fields(lines, {"VOQ Set Size": "voq_set_size"}, "voq_set_size"),
        base_voq_id=lines.expect(r"Base VOQ ID : (\d+)")[1],
        base_vsc_ids=lines.expect(r"Base VSC IDs : (\d+(?:, \d+)*)")[1].split(", "),
        **fields(
            lines,
            {
                "VOQ State": "voq_state",
                "VOQ Flush": "voq_flush",
                "Is Empty": "is_empty",
            },
            flags={"is_empty": YES_NO},
        ),
    )
    if lines.take(r"\| VOQ Profile details \|"):
        profiles: dict[str, Profile] = {}
        while lines.rows:
            row = lines.expect(rf"Profile OID : (\d+\({HEX}\))")
            add(profiles, row[1], _profile(lines), row[0])
        if not profiles:
            raise ValueError("Missing VOQ profiles")
        result["profiles"] = profiles
    lines.finish()
    return result


def _buffers(lines: Lines) -> dict[str, BufferConfig]:
    lines.expect("DTS Hardmax Softmax PortSMin GlblSMin PortStEnd QEnable")
    buffers: dict[str, BufferConfig] = {}
    while row := lines.take(r"(\d+) (.+)"):
        cells = re.findall(CELL, row[2])
        if len(cells) != 12:
            raise ValueError(f"Invalid buffer settings: {row[0]}")
        entry: dict[str, object] = dict(
            values(row[0], "dts q_enable", [cells[0], cells[-1]], strings="q_enable")
        )
        for i, key in enumerate(
            ("hardmax", "softmax", "port_s_min", "glbl_s_min", "port_st_end")
        ):
            pair = numbers(row[0], "first second", cells[1 + 2 * i : 3 + 2 * i])
            if pair:
                entry[key] = list(pair.values())
        add(buffers, row[1], cast(BufferConfig, entry), row[0])
    return buffers


_PRIORITY = "Priority Shaped/shared weight shaping_step"
_THRESHOLDS = "Weight0 Max_Th0 Min_Th0 Weigth1 Max_Th1 Min_Th1 Weight2 Max_Th2 Min_Th2"


def _shaping(row: str, *, sharped: bool) -> Shaping:
    keys = "priority shaped_shared weight shaping_step"
    if sharped:
        keys += " sharped_weight"
    return cast(
        Shaping, values(row, keys, re.findall(CELL, row), strings="shaped_shared")
    )


def _port(lines: Lines) -> PortConfig:
    data: dict[str, object] = dict(timed_header(lines))
    loc = lines.expect(
        rf"Asic:(\d+) Core:(\d+) DATA Port:(\d+) GPN:(\d+) LinkSpeed:({HEX})"
    )
    data.update(
        asic=loc[1], core=loc[2], data_port=loc[3], gpn=loc[4], link_speed=loc[5]
    )
    h = lines.expect(r"AFD:(\S+) FlatAFD:(\S+) QoSMap:(\S+) HW Queues: (\d+) - (\d+)")
    data.update(hw_queues_start=h[4], hw_queues_end=h[5])
    s = lines.expect(
        r"DrainFast:(\S+) PortSoftStart:(\d+) - (\d+)(?: BufferSharing:(\S+))?"
    )
    data["port_soft_start"] = [int(s[2]), int(s[3])]
    states = "afd flat_afd qos_map drain_fast"
    data.update(values(h[0], states, [h[1], h[2], h[3], s[1]], strings=states))
    if s[4] and not is_placeholder(s[4]):
        data["buffer_sharing"] = s[4]
    buffers = _buffers(lines)
    lines.expect(_PRIORITY + " sharpedWeight")
    shaping: dict[str, Shaping] = {}
    while row := lines.take(r"(\d+) (.+)"):
        add(shaping, row[1], _shaping(row[2], sharped=True), row[0])
    lines.expect("Port Port Port Port( Port)?")
    header = lines.expect(_PRIORITY + "( sharpedWeight)?")
    port = _shaping(lines.expect(".+")[0], sharped=bool(header[1]))
    lines.expect(_THRESHOLDS)
    thresholds: dict[str, dict[str, int]] = {}
    keys = "weight0 max_th0 min_th0 weight1 max_th1 min_th1 weight2 max_th2 min_th2"
    while lines.rows:
        row = lines.expect(r"(\d+) (.+)")
        add(thresholds, row[1], numbers(row[0], keys, re.findall(CELL, row[2])), row[0])
    if not buffers or not shaping or not thresholds:
        raise ValueError("Missing queue configuration rows")
    data.update(
        buffers=buffers, shaping=shaping, port_shaping=port, thresholds=thresholds
    )
    return cast(PortConfig, data)


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed (?P<mode>active|standby) qos queue config"
    r" interface (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*)",
    doc_template=(
        "show platform hardware fed <mode> qos queue config interface <interface>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed switch (?P<switch>[^\s|]+) qos queue"
    r" config interface (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*)",
    doc_template=(
        "show platform hardware fed switch <switch> qos queue config"
        " interface <interface>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed (?P<mode>active|standby) qos queue config"
    r" internal port_type recycle-port port_num all asic"
    r" (?P<asic_number>[^\s|]+)",
    doc_template=(
        "show platform hardware fed <mode> qos queue config internal"
        " port_type recycle-port port_num all asic <asic-number>"
    ),
)
class ShowPlatformHardwareFedQosQueueConfigParser(
    BaseParser[
        ShowPlatformHardwareFedQosQueueConfigResult,
        "ShowPlatformHardwareFedQosQueueConfigResultWithNulls",
    ]
):
    """Parse FED QoS queue config output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareFedQosQueueConfigResult:
        """Read the reported QoS queue config data."""
        # Some terminals print backspaces before each HBM threshold.
        # The rulers span pairs of limits or omit the queue ID.
        buffer_gaps = (2, 6, 9, 15, 19, 25, 29, 35, 39, 45, 49, 55)
        lines = report(
            output.replace("\b", ""),
            columns={
                "DTS Hardmax Softmax PortSMin GlblSMin PortStEnd QEnable": buffer_gaps,
                _PRIORITY + " sharpedWeight": (2, 10, 26, 35, 49),
                _THRESHOLDS: tuple(range(2, 74, 8)),
            },
        )
        if lines.take(r"\| VOQ Details \|"):
            return _voq(lines)
        return _port(lines)
