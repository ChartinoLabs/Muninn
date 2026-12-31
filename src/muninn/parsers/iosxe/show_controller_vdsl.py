"""Parse IOS-XE show controller VDSL <interface> output."""

import math
import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import (
    add,
    cli_lines,
    is_placeholder,
    read_fields,
)
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_controller_vdsl import (
        ShowControllerVdslResultWithNulls,
    )


LineNumber = Annotated[str, SchemaDoc("DSL line number.")]
Endpoint = Annotated[
    str, SchemaDoc("Transceiver and direction, XTU-R (DS) or XTU-C (US).")
]
BandName = Annotated[str, SchemaDoc("Downstream or upstream band, such as D1 or U0.")]
Direction = Annotated[str, SchemaDoc("Channel direction, DS or US.")]
ChannelName = Annotated[str, SchemaDoc("Channel name within the direction.")]


class Vendor(TypedDict, total=False):
    """Chip and modem vendor identifiers for one transceiver."""

    chip_vendor_id: str
    chip_vendor_specific: str
    chip_vendor_country: str
    modem_vendor_id: str
    modem_vendor_specific: str
    modem_vendor_country: str


class Band(TypedDict, total=False):
    """Per-band signal characteristics."""

    line_attenuation_db: float
    signal_attenuation_db: float
    noise_margin_db: float


class LineStatus(Band, total=False):
    """Line settings and accumulated counters by transceiver."""

    trellis: str
    sra: str
    sra_count: int
    bit_swap: str
    bit_swap_count: int
    attainable_rate_kbits_per_second: int
    actual_power_dbm: float
    total_fecc: int
    total_es: int
    total_ses: int
    total_loss: int
    total_uas: int
    total_lprs: int
    total_lofs: int
    total_lols: int


class Channel(TypedDict, total=False):
    """Channel rates and error correction statistics."""

    speed_kbps: int
    sra_previous_speed: int
    previous_speed: int
    total_cells: int
    user_cells: int
    reed_solomon_ec: int
    crc_errors: int
    header_errors: int
    interleave_ms: float
    actual_inp: float


class Line(TypedDict, total=False):
    """Transceiver, band, and channel readings for one line."""

    transceivers: dict[Endpoint, LineStatus]
    bands: dict[BandName, Band]
    channels: dict[Direction, dict[ChannelName, Channel]]
    counter_error: str


class ShowControllerVdslResult(TypedDict):
    """DSL controller, modem, and line statistics."""

    interface: str
    status: NotRequired[str]
    daemon_status: NotRequired[str]
    vendors: NotRequired[dict[Endpoint, Vendor]]
    serial_number_near: NotRequired[str]
    serial_number_far: NotRequired[str]
    modem_version_near: NotRequired[str]
    modem_version_far: NotRequired[str]
    modem_status: NotRequired[str]
    dsl_config_mode: NotRequired[str]
    trained_mode: NotRequired[str]
    tc_mode: NotRequired[str]
    selftest_result: NotRequired[str]
    delt_configuration: NotRequired[str]
    delt_state: NotRequired[str]
    failed_full_inits: NotRequired[int]
    short_inits: NotRequired[int]
    failed_short_inits: NotRequired[int]
    modem_fw_version: NotRequired[str]
    modem_phy_version: NotRequired[str]
    modem_phy_source: NotRequired[str]
    lines: NotRequired[dict[LineNumber, Line]]
    training_log: NotRequired[str]
    training_log_filename: NotRequired[str]


_XTU = r"(XTU-R \(DS\))\s+(XTU-C \(US\))"
_CHANNELS = r"(?:[DU]S\s+Channel\d+\s*)+"
_UNITS = {
    "line_attenuation": ("dB", "db"),
    "signal_attenuation": ("dB", "db"),
    "noise_margin": ("dB", "db"),
    "actual_power": ("dBm", "dbm"),
    "attainable_rate": ("kbits/s", "kbits_per_second"),
}
_MODEM = {
    "Daemon Status": "daemon_status",
    "Serial Number Near": "serial_number_near",
    "Serial Number Far": "serial_number_far",
    "Modem Version Near": "modem_version_near",
    "Modem Version Far": "modem_version_far",
    "Modem Status": "modem_status",
    "DSL Config Mode": "dsl_config_mode",
    "Trained Mode": "trained_mode",
    "TC Mode": "tc_mode",
    "Selftest Result": "selftest_result",
    "DELT configuration": "delt_configuration",
    "DELT state": "delt_state",
    "Failed full inits": "failed_full_inits",
    "Short inits": "short_inits",
    "Failed short inits": "failed_short_inits",
    "Modem FW Version": "modem_fw_version",
    "Modem PHY Version": "modem_phy_version",
    "Modem PHY Source": "modem_phy_source",
    "Training Log": "training_log",
    "Training Log Filename": "training_log_filename",
}


def _row_values(key: str, line: str, schema: type, size: int) -> tuple[str, list[str]]:
    start = line.index(":") + 1
    text = line[start:]
    if key in _UNITS:
        unit, suffix = _UNITS[key]
        key = f"{key}_{suffix}"
        *cells, tail = text.split(unit)
        if len(cells) == size and not tail.strip():
            return key, [v.strip().replace("- ", "-") for v in cells]
        # An unavailable transceiver reading can lack its unit as well.
        cells = re.split(r"\s{2,}", text.strip())
        if len(cells) == 1:
            cells = (
                ["", cells[0]] if len(line) - len(cells[0]) >= 40 else [cells[0], ""]
            )
        if any(
            v != "NA" and not is_placeholder(v) and not v.endswith(unit) for v in cells
        ):
            raise ValueError(f"Invalid measurement: {line}")
        return key, [v.removesuffix(unit).strip().replace("- ", "-") for v in cells]
    tokens = list(re.finditer(r"'[^']*'|(?i:not set)|\S+", text))
    values = [v[0].strip("'").strip() for v in tokens]
    if len(values) == size:
        return key, values
    # Expanded tabs put bands eight spaces apart, channel readings sixteen
    # apart, and the two transceiver columns at offsets 24 and 48.
    offset, width = {Band: (24, 8), Channel: (16, 16)}.get(schema, (16, 24))
    cells = [""] * size
    previous = -1
    for token, value in zip(tokens, values, strict=True):
        index = (start + token.start() - offset) // width
        if index <= previous or index >= size:
            raise ValueError(f"Misaligned VDSL row: {line}")
        cells[index] = value
        previous = index
    return key, cells


def _distribute(line: str, schema: type, columns: list[dict]) -> None:
    label, sep, _ = line.partition(":")
    if not sep or not columns:
        raise ValueError(f"Invalid VDSL row: {line}")
    key = re.sub(r"[\s(-]+", "_", label.strip().lower().rstrip(")"))
    key, values = _row_values(key, line, schema, len(columns))
    kind = schema.__annotations__.get(key)
    if not kind or len(values) != len(columns):
        raise ValueError(f"Invalid VDSL row: {line}")
    for column, value in zip(columns, values, strict=True):
        if value == "NA" or is_placeholder(value):
            continue
        try:
            item = kind(value)
        except ValueError as exc:
            raise ValueError(f"Invalid VDSL value: {line}") from exc
        if isinstance(item, float) and not math.isfinite(item):
            raise ValueError(f"Invalid VDSL value: {line}")
        add(column, key, item, line)


def _channel_table(lines: Lines, header: str) -> dict:
    channels: dict = {}
    columns = []
    for direction, name in re.findall(r"([DU]S)\s+(Channel\d+)", header):
        column = {}
        add(channels.setdefault(direction, {}), name, column, header)
        columns.append(column)
    while lines.rows and not re.match(r"Training Log|Line \d+:", lines.next_line):
        _distribute(lines.rows.popleft(), Channel, columns)
    return {
        direction: {k: v for k, v in group.items() if v}
        for direction, group in channels.items()
        if any(group.values())
    }


def _line_status(lines: Lines) -> Line:
    result = Line()
    endpoints = lines.expect(_XTU).groups()
    transceivers: dict = {name: {} for name in endpoints}
    bands: dict = {}
    while lines.rows and not re.match(r"Training Log|Line \d+:", lines.next_line):
        if header := lines.take(_CHANNELS):
            if channels := _channel_table(lines, header[0]):
                result["channels"] = channels
            break
        if row := lines.take(r"Per Band Status:\s+(.+)"):
            for name in row[1].split():
                add(bands, name, {}, row[0])
        elif "(dB):" in lines.next_line:
            _distribute(lines.rows.popleft(), Band, list(bands.values()))
        elif lines.next_line == "cannot access pm lineinit counters":
            error = lines.rows.popleft()
            add(cast(dict, result), "counter_error", error, error)
        else:
            _distribute(lines.rows.popleft(), LineStatus, list(transceivers.values()))
    if any(transceivers.values()):
        result["transceivers"] = {k: v for k, v in transceivers.items() if v}
    if any(bands.values()):
        result["bands"] = {k: v for k, v in bands.items() if v}
    return result


@register(
    OS.CISCO_IOSXE,
    r"show controllers vdsl (?P<interface>\d+(?:/\d+)*)",
    doc_template="show controllers vdsl <interface>",
)
@register(
    OS.CISCO_IOSXE,
    r"show controller VDSL (?P<interface>\d+(?:/\d+)*)",
    doc_template="show controller VDSL <interface>",
)
class ShowControllerVdslParser(
    BaseParser[ShowControllerVdslResult, "ShowControllerVdslResultWithNulls"]
):
    """Parse show controller VDSL <interface>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowControllerVdslResult:
        """Read show controller VDSL <interface> output."""
        lines = Lines("\n".join(cli_lines(output)))
        header = lines.expect(r"Controller (VDSL \d+(?:/\d+)*) is (.+)")
        result: dict = {
            "interface": canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
        }
        if not is_placeholder(header[2]):
            result["status"] = header[2]
        modem = []
        while lines.rows:
            if row := lines.take(_XTU):
                vendors: dict = {name: {} for name in row.groups()}
                while re.match(r"(?:Chip|Modem) Vendor ", lines.next_line):
                    _distribute(lines.rows.popleft(), Vendor, list(vendors.values()))
                add(result, "vendors", {k: v for k, v in vendors.items() if v}, row[0])
            elif row := lines.take(r"Line (\d+):"):
                add(result.setdefault("lines", {}), row[1], _line_status(lines), row[0])
            else:
                modem.append(lines.rows.popleft())
        result.update(
            read_fields(
                modem,
                _MODEM,
                {"failed_full_inits", "short_inits", "failed_short_inits"},
                strict=True,
            )
        )
        return cast(ShowControllerVdslResult, result)
