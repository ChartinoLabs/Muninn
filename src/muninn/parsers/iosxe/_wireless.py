"""Tables shared by IOS-XE wireless controller commands."""

import re
from collections import Counter
from collections.abc import Iterator
from typing import Annotated, NotRequired, TypedDict, cast

from muninn.parsers.iosxe._columns import MISSING, NUMBER, is_unset
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import MAC_ADDRESS
from muninn.schema import SchemaDoc

ApName = Annotated[str, SchemaDoc("Access point name.")]
Slot = Annotated[str, SchemaDoc("AP radio slot number.")]
PolicyProfile = Annotated[str, SchemaDoc("Policy profile name.")]


def heading(lines: Lines, *headers: str) -> str:
    """Identify the layout by its column names, allowing for different padding."""
    header = " ".join(lines.next_line.split())
    if header not in headers:
        raise ValueError(f"Expected wireless table heading, got: {lines.next_line}")
    lines.rows.popleft()
    lines.expect("-{3,}")
    return header


def read_count(lines: Lines, label: str) -> int | None:
    """Read a printed total, including a value repeated after a page break."""
    pattern = rf"{label}\s*:\s*({NUMBER})"
    value = lines.expect(pattern)[1]
    if value.isdecimal():
        return int(value)
    for line in lines.rows:
        if (row := re.fullmatch(pattern, line)) and row[1].isdecimal():
            return int(row[1])
    return None


def table(lines: Lines, header: str, count: int | None = None) -> Iterator[str]:
    """Read rows across page breaks, checking repeated headings and totals."""
    if not lines.rows and count != 0:
        raise ValueError(f"No rows under {header}")
    while lines.rows:
        if lines.next_line.startswith("Number of ") and header.startswith(
            ("AP Name Slots", "AP Name AP Mac", "Base MAC", "Policy Profile ")
        ):
            label = "Policy Profiles" if header.startswith("Policy Profile ") else "APs"
            total = lines.expect(rf"Number of {label}:\s*({NUMBER})")
            if total[1].isdecimal() and int(total[1]) != count:
                raise ValueError(f"Conflicting total: {total[0]}")
            heading(lines, header)
        elif " ".join(lines.next_line.split()) == header:
            heading(lines, header)
        yield lines.expect(".+")[0]


def fields(row: re.Match[str], *numbers: str) -> dict:
    """Omit absent cells and convert numeric columns without changing identifiers."""
    values = {}
    for name, value in row.groupdict().items():
        if value is None or is_unset(value.strip()):
            continue
        if name in numbers:
            if not value.isdecimal():
                raise ValueError(f"Invalid {name}: {row[0]}")
            values[name] = int(value)
        else:
            values[name] = value
    return values


WORDS = r"\S+(?: \S+)*"


def _starts(header: str, columns: tuple[str, ...], line: str) -> list[int]:
    starts = [0]
    for label in columns:
        match = re.search(r"\s+".join(label.split()), header)
        if not match:
            raise ValueError(f"Missing column {label}: {header}")
        starts.append(match.start())
    # In radio and client reports the padding after the AP name can be
    # shorter than in the heading. Align the columns that moved together.
    if "Txpwr" in columns or "Protocol" in columns:
        first = 2 if "Protocol" in columns else 1
        positions = [token.start() for token in re.finditer(CELL, line)]
        offsets = Counter(
            pos - start
            for pos in positions
            for start in starts[first:]
            if abs(pos - start) < starts[first] - starts[first - 1]
        )
        if offsets:
            offset, hits = offsets.most_common(1)[0]
            if hits >= 2:
                starts[first:] = [pos + offset for pos in starts[first:]]
    return starts


def aligned_row(
    pattern: str, line: str, header: str, *columns: str, token_pattern: str = CELL
) -> re.Match[str]:
    """Restore empty cells using the column starts before matching a short row.

    Keep multiword cells together. Redacted names sometimes shift columns, so
    prefer a complete match when the row is not aligned with the heading.
    """
    starts = _starts(header, columns, line)
    if "Protocol" in columns:
        # Only the state can contain several words in a client row.
        state = starts[columns.index("State") + 1]
        token_pattern = rf"(?<=^.{{{state}}}){WORDS}|{CELL}"
    first = re.match(r"\S+\s+", line.expandtabs())
    if not first or first.end() < starts[1] // 2:
        raise ValueError(f"Short wireless table row: {line}")
    cells = [""] * len(starts)
    for token in re.finditer(token_pattern, line):
        index = min(range(len(starts)), key=lambda i: abs(starts[i] - token.start()))
        if cells[index]:
            return match_row(pattern, line)
        cells[index] = token[0]
    if all(cells) or sum(bool(cell) for cell in cells) < 2:
        return match_row(pattern, line)
    # A filled column can leave just one space before the next value.
    if any(
        not cell and line[pos : pos + 1].strip()
        for pos, cell in zip(starts, cells, strict=True)
    ):
        return match_row(pattern, line)
    padded = "  ".join(cell or "-" for cell in cells)
    match = re.fullmatch(pattern, padded)
    if match and not is_unset(match[1]):
        return match
    return match_row(pattern, line)


def match_row(pattern: str, line: str) -> re.Match[str]:
    """Require a complete table row and a usable first identifier."""
    match = re.fullmatch(pattern, line)
    if not match or is_unset(match[1]):
        raise ValueError(f"Invalid wireless table row: {line}")
    return match


class Radio(TypedDict):
    """One radio slot, including literal power and channel selection markers."""

    mac_address: NotRequired[str]
    admin_state: NotRequired[str]
    oper_state: NotRequired[str]
    width: NotRequired[int]
    tx_power_level: NotRequired[str]
    tx_power_dbm: NotRequired[int]
    channel: NotRequired[str]
    mode: NotRequired[str]
    subband: NotRequired[str]


_RADIO_HEADER = "AP Name Mac Address Slot Admin State Oper State Width Txpwr "
_RADIO = (
    rf"(\S+)\s+(?P<mac_address>{MAC_ADDRESS}|{MISSING})\s+(\d+)\s+"
    rf"(?P<admin_state>{CELL})\s+(?P<oper_state>{CELL})\s+(?P<width>{NUMBER})\s+"
    rf"(?:(?P<tx_power_level>\*?\d+/\d+)\s+"
    rf"\((?P<tx_power_dbm>-?\d+|{MISSING}) dBm\)|{MISSING})"
)
_CHANNEL = rf"(?P<channel>\([^)]+\)\*?|{MISSING})"
_MODE = rf"(?P<mode>{CELL})"


def radios(lines: Lines, *, dual_band: bool) -> dict[str, dict[str, Radio]]:
    """Read both radio layouts without losing a second slot on the same AP."""
    columns = lines.next_line
    if dual_band:
        header = heading(lines, _RADIO_HEADER + "Mode Subband channel")
        trailing = ("Mode", "Subband", "channel")
        tail = r"\s+" + _MODE + rf"\s+(?P<subband>{CELL})(?:\s+{_CHANNEL})?"
    else:
        header = heading(
            lines, _RADIO_HEADER + "Channel", _RADIO_HEADER + "Channel Mode"
        )
        trailing = ("Channel",)
        tail = rf"(?:\s+{_CHANNEL})?"
        if header.endswith(" Mode"):
            trailing += ("Mode",)
            tail += rf"(?:\s+{_MODE})?"
    aps: dict[str, dict[str, Radio]] = {}
    for line in table(lines, header):
        row = aligned_row(
            _RADIO + tail,
            line,
            columns,
            "Mac Address",
            "Slot",
            "Admin",
            "Oper",
            "Width",
            "Txpwr",
            *trailing,
            token_pattern=rf"\*?\d+/\d+ \([^)]+\)|{CELL}",
        )
        values = fields(row, "width")
        if "tx_power_dbm" in values:
            values["tx_power_dbm"] = int(row["tx_power_dbm"])
        add(aps.setdefault(row[1], {}), row[3], cast(Radio, values), line)
    return aps


CLIENT_HEADER = "MAC Address AP Name Type ID State Protocol Method"
CLIENT_PREFIX = rf"({MAC_ADDRESS})\s+(?P<ap_name>{CELL})\s+"
CLIENT_TYPE = rf"(?P<type>{CELL})\s+(?P<id>{NUMBER})\s+"
CLIENT_STATE = rf"(?P<state>\S+(?: \S+)*)\s+(?P<protocol>{CELL})\s+(?P<method>{CELL})"


def client_row(pattern: str, line: str, header: str) -> re.Match[str]:
    """Keep a multiword state together when the method or role is blank."""
    columns = [
        "AP Name",
        *(("WLAN",) if "WLAN" in header else ("Type", "ID")),
        "State",
        "Protocol",
        "Method",
    ]
    if header.endswith("Role"):
        columns.append("Role")
    elif "RLOC" in header:
        columns.extend(("L2", "RLOC"))
    return aligned_row(pattern, line, header, *columns)
