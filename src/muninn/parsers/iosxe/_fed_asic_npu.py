"""Read the shared DSC dumps and eye measurements in IOS-XE diagnostics."""

import json
from typing import Annotated, NotRequired, TypedDict, cast, get_type_hints

from muninn.nulls import _matches
from muninn.parsers.iosxe._ethernet_controller import Diagnostic, diagnostic
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._security import Lines
from muninn.schema import SchemaDoc

ObjectName = Annotated[str, SchemaDoc("Object name printed in the DSC dump.")]
Field = Annotated[str, SchemaDoc("Diagnostic field or counter label.")]
SerdesId = Annotated[str, SchemaDoc("SerDes identifier.")]
Bank = Annotated[str, SchemaDoc("Register bank name.")]
RegisterKey = Annotated[str, SchemaDoc("Register address or SerDes identifier field.")]
Lane = Annotated[str, SchemaDoc("Lane index label.")]
Scalar = str | int | bool | float
Reading = Scalar | list[int] | list[bool]
Settings = dict[Field, Reading | dict[Field, int]]
RegisterSet = dict[RegisterKey, int | str]


class Transition(TypedDict):
    """A timestamped MAC state change in capture order."""

    new_state: str
    timestamp: str


class MacStatus(TypedDict, total=False):
    """Status and counters common to the MPP port and multiport PHY."""

    mac_state_histogram: dict[Field, int | dict[Field, int]]
    mac_port_config: Settings
    mac_port_status: dict[Field, Reading]
    mib_counters: dict[Field, int | list[int]]
    state_transition_history: NotRequired[list[Transition]]


class SerdesStatus(TypedDict, total=False):
    """SerDes readings, retaining lane order for anonymous RX and TX rows."""

    Firmware_Version: dict[Field, str]
    rx_status: list[dict[Field, Reading]]
    tx_status: list[dict[Field, int]]
    fw_rx_status: dict[SerdesId, dict[Field, int]]
    fir_shadow: dict[SerdesId, dict[Field, int]]


class MultiportPhy(MacStatus, total=False):
    """PHY settings and diagnostics, including register banks and eye data."""

    save_state_timestamp: NotRequired[str]
    device_info: dict[Field, str]
    mac_port_soft_state: dict[Field, Scalar]
    fec_status: NotRequired[
        dict[Field, bool | dict[Field, Reading | dict[Lane, dict[Field, Scalar]]]]
    ]
    test_mode: list[str]
    serdes_parameters: dict[Lane, dict[Field, int]]
    serdes_config: dict[Field, dict[SerdesId, dict[Field, Settings]]]
    serdes_status: SerdesStatus
    eye_capture: dict[Field, dict[SerdesId, dict[Field, Reading]]]
    reg_dump: dict[Bank, dict[SerdesId, RegisterSet] | list[RegisterSet]]


class Request(TypedDict):
    """Coordinates of the NPU diagnostic request."""

    asic_instance: int
    port: int
    link: int
    command: int


class DscDump(Request):
    """DSC status objects and diagnostic result."""

    mpp_ports: NotRequired[dict[ObjectName, MacStatus]]
    multiport_phys: NotRequired[dict[ObjectName, MultiportPhy]]
    mac_ports: NotRequired[dict[ObjectName, dict[Field, dict[Field, Reading]]]]
    diagnostic: NotRequired[Diagnostic]


def request(lines: Lines) -> Request:
    """Read the common NPU request line."""
    data = lines.expect(
        r"npu_pdsf_procagent_get_eye_common : asic inst (\d+) "
        r"port (\d+) link (\d+) command (\d+)"
    )

    return Request(
        asic_instance=int(data[1]),
        port=int(data[2]),
        link=int(data[3]),
        command=int(data[4]),
    )


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    obj: dict = {}
    for name, value in pairs:
        if name in obj:
            raise ValueError(
                f"Repeated DSC field: {json.dumps(name)}: {json.dumps(value)}"
            )
        obj[name] = value
    # NONE selects a real MAC mode (for example, no flow control).
    return {
        name: value
        for name, value in obj.items()
        if value is not None
        and (
            not isinstance(value, str)
            or not is_placeholder(value)
            or (value == "NONE" and (name.endswith("_mode") or name == "fec_bypass"))
        )
    }


def _by_serdes(entries: list[dict], *, settings: bool = False) -> dict:
    if not isinstance(entries, list):
        raise ValueError(f"Invalid SerDes rows: {entries}")
    result: dict = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError(f"Invalid SerDes entry: {json.dumps(entry)}")
        record = entry.get("rx_settings") if settings else entry
        if not isinstance(record, dict) or "serdes_id" not in record:
            raise ValueError(f"Missing SerDes ID: {json.dumps(entry)}")
        identifier = str(record["serdes_id"])
        if identifier in result:
            raise ValueError(f"Duplicate SerDes entry: {json.dumps(entry)}")
        result[identifier] = entry
    return result


def _phy(data: dict) -> MultiportPhy:
    if "test_mode" in data:
        modes = data["test_mode"]
        if not isinstance(modes, dict) or any(v != {} for v in modes.values()):
            raise ValueError(f"Unexpected test mode data: {modes}")
        data["test_mode"] = list(modes)
    for section, name in (
        ("serdes_config", "serdes_settings"),
        ("serdes_status", "fw_rx_status"),
        ("serdes_status", "fir_shadow"),
        ("eye_capture", "veye_data"),
    ):
        group = data.get(section, {})
        if not isinstance(group, dict):
            raise ValueError(f"Invalid {section}: {group}")
        if name in group:
            group[name] = _by_serdes(group[name], settings=name == "serdes_settings")
    banks = data.get("reg_dump", {})
    if not isinstance(banks, dict):
        raise ValueError(f"Invalid register dump: {banks}")
    for bank, rows in banks.items():
        # Only the debug banks are anonymous, even for an empty bank.
        if not bank.startswith(("an_debug_", "lt_debug_")):
            data["reg_dump"][bank] = _by_serdes(rows)
    return cast(MultiportPhy, data)


def _validate_section(data: dict, schema: type) -> None:
    # JSON parsing verifies syntax only. Check the nested values after indexing.
    hints = get_type_hints(schema)
    for name, value in data.items():
        if name not in hints or not _matches(value, hints[name]):
            raise ValueError(f"Invalid DSC field: {name}: {json.dumps(value)}")


# The FED dump mixes native JSON flags with quoted booleans. The controller
# command shares the decoder but preserves its original JSON representations.
_DSC_FLAGS = frozenset(
    """
    rx_lpi_en tx_lpi_en link_state tx_state rx_lpi_active tx_lpi_active
    rx_sync_status high_ber pcs_status tune_status an_enabled check_ser_ber
    continuous_tuning dfe_eid enable_eid ignore_long_tune link_management
    m_is_stop_at_state pcal_stop_rx_disabled rx_fc_term_mode
    serdes_post_anlt_tune_disable tune_timeout_inform fec_debug_enabled
    is_rs_fec is_mse_valid is_firs_valid is_left_eye_good is_right_eye_good
    """.split()
) | {"full duplex", "autoneg complete"}


def _fed_object(pairs: list[tuple[str, object]]) -> dict:
    obj = _unique_object(pairs)
    for key in _DSC_FLAGS.intersection(obj):
        obj[key] = _boolean(key, obj[key])
    # RX polarity is an Enabled/Disabled mode, TX polarity a quoted flag.
    tx = obj.get("tx_settings")
    if isinstance(tx, dict) and "polarity_flipped" in tx:
        tx["polarity_flipped"] = _boolean("polarity_flipped", tx["polarity_flipped"])
    if "am_lock" in obj and not _matches(obj["am_lock"], list[bool]):
        raise ValueError(f"Invalid am_lock: {obj['am_lock']}")
    return obj


def _boolean(key: str, value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in {"true", "false"}:
        return value.lower() == "true"
    raise ValueError(f"Invalid DSC flag: {key}: {value}")


def _json(rows: list[str], *, fed: bool = True) -> dict:
    try:
        dump = json.loads(
            "\n".join(rows), object_pairs_hook=_fed_object if fed else _unique_object
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid DSC dump near: {rows[exc.lineno - 1]}") from exc
    if not isinstance(dump, dict) or not dump:
        raise ValueError(f"Missing DSC object: {dump}")
    return dump


def read_dsc_dump(lines: Lines, *, fed: bool = False) -> DscDump:
    """Decode the MPP status object and the optional port diagnostic footer."""
    result = DscDump(**request(lines))
    lines.expect("Get DSC Dump: Printing MPP status object")
    if lines.rows and not lines.rows[-1].endswith("}"):
        result["diagnostic"] = diagnostic(lines.rows.pop())
    if not lines.rows:
        raise ValueError("Missing DSC dump")
    # One terminal inserted a control sequence before a register address.
    dump = _json([line.removeprefix("\x1b[Mat1") for line in lines.rows], fed=fed)
    for name, data in dump.items():
        if not isinstance(data, dict):
            raise ValueError(f"Invalid DSC object: {name}: {data}")
        if name.startswith("mpp_port_"):
            _validate_section(data, MacStatus)
            result.setdefault("mpp_ports", {})[name] = cast(MacStatus, data)
        elif name.startswith("multiport_phy_"):
            result.setdefault("multiport_phys", {})[name] = _phy(data)
            _validate_section(data, MultiportPhy)
        elif name.startswith("mac_port_") and "." in name:
            port, _, section = name.partition(".")
            if not _matches(data, dict[Field, Reading]):
                raise ValueError(f"Invalid MAC section: {name}: {json.dumps(data)}")
            add(
                result.setdefault("mac_ports", {}).setdefault(port, {}),
                section,
                data,
                name,
            )
        else:
            raise ValueError(f"Unknown DSC object: {name}")
    return result


class Eye(TypedDict):
    """Vertical eye measurements for one SerDes."""

    serdes_id: int
    serdes_index_in_port: int
    left_eye_ber: NotRequired[float]
    right_eye_ber: NotRequired[float]
    is_left_eye_good: NotRequired[bool]
    is_right_eye_good: NotRequired[bool]
    veye_values: list[int]


class EyeCapture(TypedDict):
    """Eye data keyed by SerDes ID."""

    veye_data: dict[SerdesId, Eye]


def read_eye_capture(lines: Lines) -> EyeCapture:
    """Read the unbraced JSON fragment and index its samples by SerDes ID."""
    data = _json(["{", *lines.rows, "}"])
    if set(data) != {"eye_capture"} or not isinstance(data["eye_capture"], dict):
        raise ValueError(f"Invalid eye scan: {data}")
    eye = data["eye_capture"]
    if set(eye) != {"veye_data"}:
        raise ValueError(f"Invalid eye capture: {eye}")
    eye["veye_data"] = _by_serdes(eye["veye_data"])
    _validate_section(eye, EyeCapture)
    return cast(EyeCapture, eye)
