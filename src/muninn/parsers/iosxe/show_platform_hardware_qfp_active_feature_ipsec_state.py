"""Parse IOS-XE QFP IPsec state and message counters."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import add, cli_lines, counter_value, is_placeholder
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_ipsec_state import (  # noqa: E501
        ShowPlatformHardwareQfpActiveFeatureIpsecStateResultWithNulls,
    )


MessageType = Annotated[str, SchemaDoc("IPsec message type.")]


class MessageCounts(TypedDict):
    """Requests and replies on one message counter row."""

    request: NotRequired[int]
    reply_ok: NotRequired[int]
    reply_error: NotRequired[int]


class ShowPlatformHardwareQfpActiveFeatureIpsecStateResult(TypedDict):
    """Throughput and message counters in CLI order within each type."""

    crypto_throughput_license_aggregate_kbps: NotRequired[int | str]
    configured_throughput: NotRequired[int | str]
    message_counters: NotRequired[dict[MessageType, list[MessageCounts]]]


_LICENSE = re.compile(r"Crypto throughput license \(kbps\) \(Aggregate\):\s*(.+)")
_CONFIG = re.compile(r"Configured throughput sucessfully:\s*(.+)")
_HEADER = re.compile(r"\s*Type\s+(Request)\s+(Reply \(OK\))\s+(Reply \(Error\))")
_ROW = re.compile(rf"(\S+(?: [^\d\s]\S*)*?)\s+({NUMBER})\s+({NUMBER})\s+({NUMBER})")


def _message(
    line: str, starts: tuple[int, int, int], wrapped: str = ""
) -> tuple[str, MessageCounts]:
    # Use the heading positions for blank cells and types filling their column.
    request, ok, error = starts
    if not wrapped and (row := _ROW.fullmatch(line.strip())):
        name, *cells = row.groups()
    else:
        name = wrapped or line[:request].strip()
        cells = [line[request:ok], line[ok:error], line[error:]]
        if not name or not any(cell.strip() for cell in cells):
            raise ValueError(f"Invalid IPsec message counter: {line}")
    keys = ("request", "reply_ok", "reply_error")
    counts = {
        key: count
        for key, cell in zip(keys, cells, strict=True)
        if (count := counter_value(cell.strip(), line)) is not None
    }
    return name, cast(MessageCounts, counts)


def _messages(lines: list[str]) -> dict[str, list[MessageCounts]]:
    messages: dict[str, list[MessageCounts]] = {}
    starts = None
    rows = iter(lines)
    for line in rows:
        if header := _HEADER.fullmatch(line):
            starts = (header.start(1), header.start(2), header.start(3))
            continue
        if SEPARATOR_DASH_RE.fullmatch(line.strip()):
            continue
        if starts is None:
            raise ValueError(f"Missing IPsec counter heading before: {line}")
        if len(line) >= starts[0] and len(line.split()) == 1:
            continuation = next(rows, "")
            if not continuation.startswith(" " * starts[0]):
                raise ValueError(
                    f"Invalid IPsec message counter: {line} {continuation}"
                )
            name, counts = _message(continuation, starts, line.strip())
        else:
            name, counts = _message(line, starts)
        entries = messages.setdefault(name, [])
        if counts in entries:
            raise ValueError(f"Duplicate IPsec message counter: {line}")
        entries.append(counts)
    if not messages:
        raise ValueError("Missing IPsec message counters")
    return messages


@register(OS.CISCO_IOSXE, "show platform hardware qfp active feature ipsec state")
class ShowPlatformHardwareQfpActiveFeatureIpsecStateParser(
    BaseParser[
        ShowPlatformHardwareQfpActiveFeatureIpsecStateResult,
        "ShowPlatformHardwareQfpActiveFeatureIpsecStateResultWithNulls",
    ]
):
    """Parse QFP IPsec state and message counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareQfpActiveFeatureIpsecStateResult:
        """Read licensed or configured throughput and retain repeated types."""
        result: dict = {}
        lines = cli_lines(output, aligned=True)
        for index, raw in enumerate(lines):
            line = raw.strip()
            if line == "QFP IPSEC state:":
                continue
            if line == "Message counter:":
                result["message_counters"] = _messages(lines[index + 1 :])
                break
            if match := _LICENSE.fullmatch(line):
                key = "crypto_throughput_license_aggregate_kbps"
            elif match := _CONFIG.fullmatch(line):
                key = "configured_throughput"
            else:
                raise ValueError(f"Invalid IPsec state row: {line}")
            value = match[1].strip()
            if not is_placeholder(value):
                add(result, key, int(value) if value.isdecimal() else value, line)
        if not result:
            raise ValueError("Missing IPsec state")
        return cast(ShowPlatformHardwareQfpActiveFeatureIpsecStateResult, result)
