"""Shared IOS-XE NVE detail output handling."""

import re
from ipaddress import ip_address
from typing import NotRequired, TypedDict, cast

from muninn.parsers.iosxe._evpn import cells, present


class NveStatistics(TypedDict):
    """NVE packet and byte counters."""

    packets_in: NotRequired[int]
    bytes_in: NotRequired[int]
    packets_out: NotRequired[int]
    bytes_out: NotRequired[int]


COLUMN_TOKEN = re.compile(r"not (?:set|available)\b|\S+", re.I)
_COUNTERS = ("packets_in", "bytes_in", "packets_out", "bytes_out")


def detail_lines(output: str, *, keep_breaks: bool = False) -> list[str]:
    """Remove prompts and the command echo, retaining column alignment."""
    lines = [
        line.expandtabs().rstrip()
        for line in output.strip().splitlines()
        if keep_breaks or line.strip()
    ]
    if lines and re.fullmatch(r"[\w.-]+[>#]", lines[-1].strip()):
        lines.pop()
    if lines and re.fullmatch(
        r"(?:[\w.-]+[>#]\s*)?sh(?:ow)? nve .+ detail", lines[0].strip(), re.I
    ):
        lines.pop(0)
    while lines and not lines[0]:
        lines.pop(0)
    return lines


def addresses(value: str) -> list[str]:
    """Keep reported addresses in CLI order and preserve their spelling."""
    values = [item for item in value.split() if present(item)]
    for item in values:
        ip_address(item)
    return values


def statistics(lines: list[str]) -> NveStatistics:
    """Read the final two-line statistics table."""
    lines = [line for line in lines if line]
    if not lines or " ".join(lines[0].split()) != "Pkts In Bytes In Pkts Out Bytes Out":
        raise ValueError(f"Missing NVE counter header: {lines}")
    if len(lines) != 2:
        raise ValueError(f"Expected one NVE counter row: {lines[1:]}")
    try:
        values = COLUMN_TOKEN.findall(lines[1])
        if len(values) != len(_COUNTERS):
            ends = [m.end() for m in re.finditer(r"\b(?:In|Out)\b", lines[0])]
            values = cells(lines[1], [0, *(end + 1 for end in ends[:-1])])
        return cast(
            NveStatistics,
            {
                key: int(value)
                for key, value in zip(_COUNTERS, values, strict=True)
                if present(value)
            },
        )
    except ValueError as exc:
        raise ValueError(f"Invalid NVE counters: {lines[1]}") from exc
