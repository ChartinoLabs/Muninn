"""Parser for 'show crypto entropy status' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._security import CELL, Lines, counters, is_unset
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_entropy_status import (
        ShowCryptoEntropyStatusResultWithNulls,
    )


SourceName = Annotated[str, SchemaDoc("Entropy source name.")]


class EntropySource(TypedDict):
    """One entropy source and its reported contribution."""

    number: NotRequired[int]
    type: NotRequired[str]
    status: NotRequired[str]
    requests: NotRequired[int]
    entropy_bits: NotRequired[int]
    total_entropy_bits: NotRequired[int]
    excluded_from_target: NotRequired[bool]


class ShowCryptoEntropyStatusResult(TypedDict):
    """Entropy sources, collection times, and target."""

    sources: dict[SourceName, EntropySource]
    secure_mode: NotRequired[str]
    collection_interval_minutes: NotRequired[int]
    last_collection_minutes_ago: NotRequired[int]
    entropy_target_bits: NotRequired[int]
    entropy_actually_collected_bits: NotRequired[int]


def _columns(line: str, header: str) -> tuple[str, dict[str, str]]:
    """Keep blank columns in position without splitting multiword names."""
    columns = {"type": header.index("Type"), "status": header.index("Status")}
    if "Requests" in header:
        columns["requests"] = header.index("Requests")
    columns["bits"] = header.index("Entropy Bits")
    start = columns["type"]
    tokens = list(CELL.finditer(line, start))
    # A variable-width name can shift all the populated columns together.
    if len(tokens) > len(columns) and not line[start - 1].isspace():
        tokens = tokens[-len(columns) :]
        start = tokens[0].start()
    elif len(tokens) < len(columns) and (gap := re.match(r"\S+\s+\S.*?\s{2,}", line)):
        shifted = list(CELL.finditer(line, gap.end()))
        if len(shifted) == len(columns):
            start, tokens = gap.end(), shifted
    if len(tokens) >= len(columns):
        # A longer state can span words before the right-aligned counters.
        tail = tokens[-2:] if "requests" in columns else tokens[-1:]
        status = line[tokens[1].start() : tail[0].start()].strip()
        fields = [tokens[0][0], status, *(m[0] for m in tail)]
        return line[:start], dict(zip(columns, fields, strict=True))

    values = {}
    for token in tokens:
        field = next(k for k in reversed(columns) if columns[k] <= token.start())
        if field in values:
            raise ValueError(f"Invalid entropy row: {line}")
        values[field] = token[0]
    return line[:start], values


def _bits(bits: str, line: str, *, with_requests: bool) -> dict[str, int]:
    if not bits or is_unset(bits):
        return {}
    if with_requests:
        pair = re.fullmatch(r"(N/A|[^/]+)/(N/A|[^/]+)", bits, re.IGNORECASE)
        if not pair:
            raise ValueError(f"Invalid entropy bits: {line}")
        return counters(line, entropy_bits=pair[1], total_entropy_bits=pair[2])
    return counters(line, entropy_bits=bits)


def _source(line: str, header: str) -> tuple[str, EntropySource]:
    prefix, values = _columns(line.removesuffix("(*)").rstrip(), header)
    source = re.fullmatch(r"(\S+)\s+(.+)", prefix.strip())
    if not source or not values:
        raise ValueError(f"Invalid entropy row: {line}")
    entry: dict[str, object] = {}
    entry.update(counters(line, number=source[1]))
    if "type" in values and not is_unset(values["type"]):
        entry["type"] = values["type"]
    if "status" in values and not is_unset(values["status"]):
        entry["status"] = values["status"]
    if "requests" in values:
        entry.update(counters(line, requests=values["requests"]))
    entry.update(
        _bits(values.get("bits", ""), line, with_requests="Requests" in header)
    )
    if line.endswith("(*)"):
        entry["excluded_from_target"] = True
    return source[2], cast(EntropySource, entry)


def _sources(lines: Lines) -> dict[str, EntropySource]:
    header = lines.expect(
        r"#\s+Entropy source\s+Type\s+Status\s+(Requests\s+)?Entropy Bits"
    )
    sources: dict[str, EntropySource] = {}
    while lines.next_line:
        index = lines.next_line.split(maxsplit=1)[0]
        if not index.isdecimal() and not is_unset(index):
            break
        line = lines.rows.popleft()
        name, entry = _source(line, header[0])
        if name in sources:
            raise ValueError(f"Duplicate entropy source: {line}")
        sources[name] = entry
    if not sources:
        raise ValueError(f"Expected entropy sources: {lines.next_line}")
    return sources


@register(OS.CISCO_IOSXE, "show crypto entropy status")
class ShowCryptoEntropyStatusParser(
    BaseParser[ShowCryptoEntropyStatusResult, "ShowCryptoEntropyStatusResultWithNulls"]
):
    """Parse 'show crypto entropy status' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoEntropyStatusResult:
        """Use the column heading to distinguish the two entropy bit formats."""
        lines = Lines(command_body(output, cls.command))
        result: dict[str, object] = {"sources": _sources(lines)}
        if mode := lines.value(r"Secure mode (.+)"):
            result["secure_mode"] = mode
        if lines.take(
            r"\(\*\) - The entropy collected from SW sources "
            r"were not counted as a part of"
        ):
            lines.expect("achieving the entropy target")
        interval = lines.number(r"Fresh entropy collected once every (.+) minutes?")
        last = lines.number(r"Entropy most recently collected (.+) minutes? ago")
        if interval is not None:
            result["collection_interval_minutes"] = interval
        if last is not None:
            result["last_collection_minutes_ago"] = last
        if target := lines.take(
            r"Entropy target = (.+) bits; entropy actually collected = (.+) bits"
        ):
            result.update(
                counters(
                    target[0],
                    entropy_target_bits=target[1],
                    entropy_actually_collected_bits=target[2],
                )
            )
        lines.finish()
        return cast(ShowCryptoEntropyStatusResult, result)
