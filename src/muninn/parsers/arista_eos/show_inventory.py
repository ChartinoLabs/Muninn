"""Parser for 'show inventory' command on Arista EOS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines, populated
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import ModuleNumber, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.arista_eos.show_inventory import ShowInventoryResultWithNulls

PowerSupplyNumber = Annotated[str, SchemaDoc("Power supply number.")]
PortType = Annotated[str, SchemaDoc("Port type, such as `Management` or `Switched`.")]
Mount = Annotated[str, SchemaDoc("Storage mount path.")]
PortNumber = Annotated[str, SchemaDoc("Port number.")]


class SystemInfo(TypedDict):
    """Schema for the system information block."""

    model: NotRequired[str]
    description: str
    hardware_version: str
    serial_number: str
    manufacturing_date: NotRequired[str]
    epoch: NotRequired[str]


class PowerSupplyEntry(TypedDict):
    """Schema for a single power supply entry."""

    model: NotRequired[str]
    serial_number: NotRequired[str]


class FanModuleEntry(TypedDict):
    """Schema for a single fan module entry."""

    num_fans: NotRequired[int]
    model: NotRequired[str]
    serial_number: NotRequired[str]


class PortSummaryEntry(TypedDict):
    """Schema for a port type summary entry."""

    count: NotRequired[int]


class TransceiverEntry(TypedDict):
    """Schema for a single transceiver entry."""

    status: NotRequired[str]
    manufacturer: NotRequired[str]
    model: NotRequired[str]
    serial_number: NotRequired[str]
    revision: NotRequired[str]


class StorageDevice(TypedDict, total=False):
    """Storage mounted on the system."""

    type: str
    model: str
    serial_number: str
    revision: str
    size_gb: int


class InventoryTotals(TypedDict):
    """Schema for chassis-wide slot/port totals reported in section headers.

    These reflect the total slot capacity declared by the device (e.g.
    ``System has 52 transceiver slots``) and may exceed the number of
    populated entries when slots are empty.
    """

    power_supply_slots: NotRequired[int]
    fan_modules: NotRequired[int]
    ports: NotRequired[int]
    transceiver_slots: NotRequired[int]
    storage_devices: NotRequired[int]


class ShowInventoryResult(TypedDict):
    """Schema for 'show inventory' parsed output on Arista EOS."""

    system: SystemInfo
    totals: NotRequired[InventoryTotals]
    power_supplies: NotRequired[dict[PowerSupplyNumber, PowerSupplyEntry]]
    fan_modules: NotRequired[dict[ModuleNumber, FanModuleEntry]]
    ports: NotRequired[dict[PortType, PortSummaryEntry]]
    storage_devices: NotRequired[dict[Mount, StorageDevice]]
    transceivers: NotRequired[dict[PortNumber, TransceiverEntry]]


# Sentinel values that should be treated as absent.
_NA_SENTINELS = frozenset({"N/A", "n/a", "NA"})

# Transceiver right-split constants: split the rest of the line from the right
# to separate model, serial, and rev (all single-word) from multi-word manufacturer.
_TRANSCEIVER_RIGHT_SPLIT_FIELDS = 3  # max splits from right (model, serial, rev)
_TRANSCEIVER_MIN_PARTS = 3  # manufacturer + model + serial (minimum)
_TRANSCEIVER_PARTS_WITH_REV = 4  # manufacturer + model + serial + rev


def _clean_optional(value: str) -> str | None:
    """Return None if the value is a placeholder sentinel, else stripped string."""
    stripped = value.strip()
    if not stripped or stripped in _NA_SENTINELS:
        return None
    return stripped


# Separate Model and Description blocks precede fixed-width hardware tables.
_TABLES = {
    "power supply slot": (
        "power_supplies",
        "power_supply_slots",
        "Slot Model Serial Number",
        ("model", "serial_number"),
    ),
    "fan module": (
        "fan_modules",
        "fan_modules",
        "Module Number of Fans Model Serial Number",
        ("num_fans", "model", "serial_number"),
    ),
    "port": ("ports", "ports", "Type Count", ("count",)),
    "switched transceiver slot": (
        "transceivers",
        "transceiver_slots",
        "Port Manufacturer Model Serial Number Rev",
        ("manufacturer", "model", "serial_number", "revision"),
    ),
    "storage device": (
        "storage_devices",
        "storage_devices",
        "Mount Type Model Serial Number Rev Size (GB)",
        ("type", "model", "serial_number", "revision", "size_gb"),
    ),
}


def _columns(lines: list[str], label: str, count: int) -> list[int]:
    if (
        len(lines) < 2
        or " ".join(lines[0].split()) != label
        or not SEPARATOR_DASH_SPACE_RE.fullmatch(lines[1])
    ):
        raise ValueError(f"Expected {label} and separator: {lines[:2]}")
    starts = [m.start() for m in re.finditer("-+", lines[1])]
    if len(starts) != count:
        raise ValueError(f"Invalid {label} separator: {lines[1]}")
    del lines[:2]
    return starts


def _cells(row: str, starts: list[int]) -> list[str]:
    if row[: starts[0]].strip() or any(row[i - 1 : i].strip() for i in starts[1:]):
        raise ValueError(f"Misaligned inventory row: {row}")
    return [
        row[a:b].strip() for a, b in zip(starts, [*starts[1:], len(row)], strict=True)
    ]


def _labeled_system(lines: list[str]) -> SystemInfo:
    values: dict[str, str] = {}
    for label in ("Model", "Description"):
        _columns(lines, label, 1)
        if not lines:
            raise ValueError(f"Missing {label}")
        values[label.lower()] = lines.pop(0).strip()
    fields = ("hardware_version", "serial_number", "manufacturing_date", "epoch")
    starts = _columns(lines, "HW Version Serial Number Mfg Date Epoch", len(fields))
    if not lines:
        raise ValueError("Missing system hardware")
    row = lines.pop(0)
    for key, value in zip(fields, _cells(row, starts), strict=True):
        if populated(value):
            values[key] = value
    if not SystemInfo.__required_keys__ <= values.keys():
        raise ValueError(f"Invalid system hardware: {row}")
    return cast(SystemInfo, values)


def _component(
    row: str, fields: tuple[str, ...], cells: list[str]
) -> dict[str, object]:
    entry: dict[str, object] = {}
    for key, value in zip(fields, cells, strict=True):
        if not populated(value):
            continue
        if key in {"num_fans", "count", "size_gb"}:
            if not value.isdecimal():
                raise ValueError(f"Invalid inventory count: {row}")
            entry[key] = int(value)
        else:
            entry[key] = value
    if entry.keys() == {"manufacturer"}:
        return {"status": entry["manufacturer"]}
    if not entry and not any(cells):
        raise ValueError(f"Empty inventory row: {row}")
    return entry


def _labeled_inventory(lines: list[str]) -> ShowInventoryResult:
    result: dict[str, object] = {"system": _labeled_system(lines)}
    totals: dict[str, int] = {}
    while lines:
        heading = lines.pop(0).strip()
        match = re.fullmatch(r"System has (\d+) (.+?)s?", heading)
        if not match or match[2] not in _TABLES:
            raise ValueError(f"Invalid inventory section: {heading}")
        key, total, label, fields = _TABLES[match[2]]
        if key in result:
            raise ValueError(f"Repeated inventory section: {heading}")
        totals[total] = int(match[1])
        starts = _columns(lines, label, len(fields) + 1)
        entries = {}
        while lines and not lines[0].strip().startswith("System has "):
            row = lines.pop(0)
            name, *cells = _cells(row, starts)
            if (
                not name
                or name in entries
                or (key not in {"ports", "storage_devices"} and not name.isdecimal())
            ):
                raise ValueError(f"Invalid or repeated inventory identifier: {row}")
            entries[name] = _component(row, fields, cells)
        result[key] = entries
    if totals:
        result["totals"] = totals
    return cast(ShowInventoryResult, result)


@register(OS.ARISTA_EOS, "show inventory")
class ShowInventoryParser(
    BaseParser[ShowInventoryResult, "ShowInventoryResultWithNulls"]
):
    """Parser for 'show inventory' command on Arista EOS.

    Parses system information, power supplies, fan modules, port summary,
    and transceiver inventory from the show inventory output.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INVENTORY})

    # Section headers
    _SYSTEM_INFO_HEADER = re.compile(r"^System information$")
    _POWER_SUPPLY_HEADER = re.compile(
        r"^System has (?P<count>\d+) power supply slots?$"
    )
    _FAN_MODULE_HEADER = re.compile(r"^System has (?P<count>\d+) fan modules?$")
    _PORT_HEADER = re.compile(r"^System has (?P<count>\d+) ports?$")
    _TRANSCEIVER_HEADER = re.compile(r"^System has (?P<count>\d+) transceiver slots?$")

    # System information block: description line then hw_version serial mfg_date
    _SYSTEM_HW_LINE = re.compile(
        r"^\s*(?P<hw_version>\S+)"
        r"\s+(?P<serial>\S+)"
        r"(?:\s+(?P<mfg_date>\S+))?\s*$"
    )

    # Power supply table row
    _PSU_ROW = re.compile(
        r"^\s*(?P<slot>\d+)"
        r"\s+(?P<model>\S+)"
        r"\s+(?P<serial>\S+)\s*$"
    )

    # Fan module table row
    _FAN_ROW = re.compile(
        r"^\s*(?P<module>\d+)"
        r"\s+(?P<num_fans>\d+)"
        r"\s+(?P<model>\S+)"
        r"\s+(?P<serial>\S+)\s*$"
    )

    # Port summary table row
    _PORT_ROW = re.compile(
        r"^\s*(?P<type>[A-Za-z][\w -]*\S)"
        r"\s+(?P<count>\d+)\s*$"
    )

    # Transceiver table row: port number, then right-split rev, serial, model
    # from end since manufacturer can contain spaces.
    _TRANSCEIVER_ROW = re.compile(r"^\s*(?P<port>\d+)\s+(?P<rest>.+)$")

    # Separator line (dashes/whitespace) shared across all section tables.
    _SEPARATOR = SEPARATOR_DASH_SPACE_RE

    @classmethod
    def _parse_transceiver_row(cls, row: str) -> tuple[str, TransceiverEntry] | None:
        """Parse a single transceiver data row.

        Uses right-split to handle multi-word manufacturer names.
        Expected fields (right to left): Rev, Serial Number, Model, Manufacturer.
        """
        match = cls._TRANSCEIVER_ROW.match(row)
        if not match:
            return None

        port = match.group("port")
        rest = match.group("rest")

        # Split from the right: the last three single-word fields are
        # Rev (optional), Serial Number, and Model. Everything remaining
        # is the manufacturer name.
        parts = rest.rsplit(maxsplit=_TRANSCEIVER_RIGHT_SPLIT_FIELDS)

        if len(parts) < _TRANSCEIVER_MIN_PARTS:
            return None

        if len(parts) == _TRANSCEIVER_PARTS_WITH_REV:
            # manufacturer, model, serial, rev
            manufacturer, model, serial_raw, rev_raw = (
                parts[0],
                parts[1],
                parts[2],
                parts[3],
            )
        else:
            # manufacturer, model, serial (no rev)
            manufacturer, model, serial_raw = parts[0], parts[1], parts[2]
            rev_raw = None

        entry = TransceiverEntry(
            manufacturer=manufacturer,
            model=model,
        )
        serial = _clean_optional(serial_raw)
        if serial is not None:
            entry["serial_number"] = serial
        if rev_raw is not None:
            rev = _clean_optional(rev_raw)
            if rev is not None:
                entry["revision"] = rev

        return port, entry

    @classmethod
    def _collect_content_lines(
        cls, lines: list[str], start: int
    ) -> tuple[list[str], int]:
        """Collect non-empty content lines until the next section header.

        Returns content lines and the index of the next unconsumed line.
        """
        idx = start
        content: list[str] = []
        while idx < len(lines):
            stripped = lines[idx].strip()
            if cls._is_section_header(stripped):
                break
            if stripped:
                content.append(stripped)
            idx += 1
        return content, idx

    @classmethod
    def _parse_system_info(cls, lines: list[str], start: int) -> tuple[SystemInfo, int]:
        """Parse the System information block starting after the header.

        Returns the parsed SystemInfo and the index of the next unconsumed line.
        """
        content, idx = cls._collect_content_lines(lines, start)

        _min_system_info_lines = 2
        if len(content) < _min_system_info_lines:
            msg = "Could not parse system information block"
            raise ValueError(msg)

        description = content[0]
        match = cls._SYSTEM_HW_LINE.match(content[1])
        if not match:
            msg = "Could not parse system hardware line"
            raise ValueError(msg)

        result = SystemInfo(
            description=description,
            hardware_version=match.group("hw_version"),
            serial_number=match.group("serial"),
        )
        mfg_date = match.group("mfg_date")
        if mfg_date is not None:
            result["manufacturing_date"] = mfg_date

        return result, idx

    @classmethod
    def _is_section_header(cls, stripped: str) -> bool:
        """Check if a stripped line is a section header."""
        return bool(
            cls._SYSTEM_INFO_HEADER.match(stripped)
            or cls._POWER_SUPPLY_HEADER.match(stripped)
            or cls._FAN_MODULE_HEADER.match(stripped)
            or cls._PORT_HEADER.match(stripped)
            or cls._TRANSCEIVER_HEADER.match(stripped)
        )

    @classmethod
    def _parse_table_rows(cls, lines: list[str], start: int) -> tuple[list[str], int]:
        """Skip header/separator lines and collect data rows until next section.

        Returns a list of raw data lines and the next unconsumed line index.
        """
        idx = start
        data_lines: list[str] = []
        past_separator = False

        while idx < len(lines):
            line = lines[idx]
            stripped = line.strip()

            if cls._is_section_header(stripped):
                break

            if not stripped:
                idx += 1
                continue

            if cls._SEPARATOR.match(stripped):
                past_separator = True
                idx += 1
                continue

            if not past_separator:
                idx += 1
                continue

            data_lines.append(line)
            idx += 1

        return data_lines, idx

    @classmethod
    def _parse_power_supplies(
        cls, data_lines: list[str]
    ) -> dict[str, PowerSupplyEntry]:
        """Parse power supply table rows into a dict keyed by slot number."""
        result: dict[str, PowerSupplyEntry] = {}
        for row in data_lines:
            match = cls._PSU_ROW.match(row)
            if match:
                slot = match.group("slot")
                entry = PowerSupplyEntry(model=match.group("model"))
                serial = _clean_optional(match.group("serial"))
                if serial is not None:
                    entry["serial_number"] = serial
                result[slot] = entry
        return result

    @classmethod
    def _parse_fan_modules(cls, data_lines: list[str]) -> dict[str, FanModuleEntry]:
        """Parse fan module table rows into a dict keyed by module number."""
        result: dict[str, FanModuleEntry] = {}
        for row in data_lines:
            match = cls._FAN_ROW.match(row)
            if match:
                module = match.group("module")
                entry = FanModuleEntry(
                    num_fans=int(match.group("num_fans")),
                    model=match.group("model"),
                )
                serial = _clean_optional(match.group("serial"))
                if serial is not None:
                    entry["serial_number"] = serial
                result[module] = entry
        return result

    @classmethod
    def _parse_ports(cls, data_lines: list[str]) -> dict[str, PortSummaryEntry]:
        """Parse port summary table rows into a dict keyed by port type."""
        result: dict[str, PortSummaryEntry] = {}
        for row in data_lines:
            match = cls._PORT_ROW.match(row)
            if match:
                port_type = match.group("type").strip()
                result[port_type] = PortSummaryEntry(
                    count=int(match.group("count")),
                )
        return result

    @classmethod
    def _parse_transceivers(cls, data_lines: list[str]) -> dict[str, TransceiverEntry]:
        """Parse transceiver table rows into a dict keyed by port number."""
        result: dict[str, TransceiverEntry] = {}
        for row in data_lines:
            entry_result = cls._parse_transceiver_row(row)
            if entry_result is not None:
                port, entry = entry_result
                result[port] = entry
        return result

    @classmethod
    def parse(cls, output: str) -> ShowInventoryResult:
        """Parse 'show inventory' output on Arista EOS.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed inventory information keyed by component name.

        Raises:
            ValueError: If the system information block cannot be parsed.
        """
        lines = cli_lines(output, "show inventory")
        if (
            len(lines) > 2
            and lines[0].strip() == "System information"
            and lines[1].strip() == "Model"
            and re.fullmatch("-+", lines[2].strip())
        ):
            return _labeled_inventory(lines[1:])

        return cls._parse_compact(output)

    @classmethod
    def _parse_compact(cls, output: str) -> ShowInventoryResult:
        lines = output.splitlines()
        idx = 0

        system: SystemInfo | None = None
        totals: InventoryTotals = {}
        result: dict[str, object] = {}

        while idx < len(lines):
            stripped = lines[idx].strip()

            if not stripped:
                idx += 1
                continue

            if cls._SYSTEM_INFO_HEADER.match(stripped):
                idx += 1
                system, idx = cls._parse_system_info(lines, idx)
            elif psu_match := cls._POWER_SUPPLY_HEADER.match(stripped):
                totals["power_supply_slots"] = int(psu_match.group("count"))
                idx += 1
                data_lines, idx = cls._parse_table_rows(lines, idx)
                result["power_supplies"] = cls._parse_power_supplies(data_lines)
            elif fan_match := cls._FAN_MODULE_HEADER.match(stripped):
                totals["fan_modules"] = int(fan_match.group("count"))
                idx += 1
                data_lines, idx = cls._parse_table_rows(lines, idx)
                result["fan_modules"] = cls._parse_fan_modules(data_lines)
            elif port_match := cls._PORT_HEADER.match(stripped):
                totals["ports"] = int(port_match.group("count"))
                idx += 1
                data_lines, idx = cls._parse_table_rows(lines, idx)
                result["ports"] = cls._parse_ports(data_lines)
            elif xcvr_match := cls._TRANSCEIVER_HEADER.match(stripped):
                totals["transceiver_slots"] = int(xcvr_match.group("count"))
                idx += 1
                data_lines, idx = cls._parse_table_rows(lines, idx)
                result["transceivers"] = cls._parse_transceivers(data_lines)
            else:
                idx += 1

        if system is None:
            msg = "No system information block found in output"
            raise ValueError(msg)

        if totals:
            result["totals"] = totals
        result["system"] = system
        return cast(ShowInventoryResult, result)
