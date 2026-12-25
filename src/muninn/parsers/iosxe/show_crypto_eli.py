"""Parser for 'show crypto eli' on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._security import Lines, counters, is_unset
from muninn.parsers.iosxe.show_crypto_eli_all import EngineName
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_eli import ShowCryptoEliResultWithNulls


class SessionCounters(TypedDict):
    """IPsec session counters."""

    active: NotRequired[int]
    max: NotRequired[int]
    failed: NotRequired[int]
    created: NotRequired[int]


class DHUsage(TypedDict):
    """DH buffers by state."""

    in_use: NotRequired[int]
    freeing: NotRequired[int]
    free: NotRequired[int]


class DHCalculations(TypedDict):
    """DH calculation counters."""

    p1: NotRequired[int]
    ss: NotRequired[int]


class DHPregeneration(TypedDict):
    """DH pregeneration summary."""

    count: NotRequired[int]
    lifetime_seconds: NotRequired[int]
    calculations: NotRequired[DHCalculations]


class EngineEntry(TypedDict):
    """An engine from the details or the numbered DH usage summary."""

    state: NotRequired[str]
    capabilities: NotRequired[list[str]]
    ipsec_sessions: NotRequired[SessionCounters]
    engine_number: NotRequired[int]
    dh_usage: NotRequired[DHUsage]


class ShowCryptoEliResult(TypedDict):
    """Crypto engines with optional hardware and DH summaries."""

    hardware_encryption: NotRequired[str]
    number_of_hardware_crypto_engines: NotRequired[int]
    engines: dict[EngineName, EngineEntry]
    dh_pregeneration: NotRequired[DHPregeneration]


def _engine(lines: Lines, state: str) -> EngineEntry:
    entry: EngineEntry = {}
    if not is_unset(state):
        entry["state"] = state
    if caps := lines.value(r"Capability\s*:\s*(.+)"):
        entry["capabilities"] = [
            cap.strip() for cap in lines.comma_list(caps).split(",")
        ]
    if sessions := lines.take(
        r"IPSec-Session\s*:\s*(.+?) active,\s*(.+?) max,"
        r"\s*(.+?) failed,\s*(.+?) created"
    ):
        counts = counters(
            sessions[0],
            active=sessions[1],
            max=sessions[2],
            failed=sessions[3],
            created=sessions[4],
        )
        if counts:
            entry["ipsec_sessions"] = cast(SessionCounters, counts)
    return entry


def _dh_summary(lines: Lines, result: ShowCryptoEliResult) -> None:
    dh: DHPregeneration = {}
    if (count := lines.number(r"Number of DH's pregenerated\s*=\s*(.+)")) is not None:
        dh["count"] = count
    if (lifetime := lines.number(r"DH lifetime\s*=\s*(.+) seconds")) is not None:
        dh["lifetime_seconds"] = lifetime
    if calc := lines.take(r"DH calculations:\s*P1 (.+),\s*SS (.+)"):
        if counts := counters(calc[0], p1=calc[1], ss=calc[2]):
            dh["calculations"] = cast(DHCalculations, counts)
    if dh:
        result["dh_pregeneration"] = dh


def _dh_usage(lines: Lines, engines: dict[str, EngineEntry]) -> None:
    seen: set[str] = set()
    while summary := lines.take(r"crypto engine (\S+):\s*(.+)"):
        engine = engines.setdefault(summary[2], {})
        if summary[2] in seen:
            raise ValueError(f"Duplicate engine summary: {summary[0]}")
        seen.add(summary[2])
        if number := counters(summary[0], engine_number=summary[1]):
            engine["engine_number"] = number["engine_number"]
        if usage := lines.take(
            r"(?i)DH in use/freeing/free - (N/A|[^/]+)/(N/A|[^/]+)/(N/A|[^/]+)"
        ):
            counts = counters(
                usage[0], in_use=usage[1], freeing=usage[2], free=usage[3]
            )
            if counts:
                engine["dh_usage"] = cast(DHUsage, counts)


@register(OS.CISCO_IOSXE, "show crypto eli")
class ShowCryptoEliParser(
    BaseParser[ShowCryptoEliResult, "ShowCryptoEliResultWithNulls"]
):
    """Parse 'show crypto eli' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoEliResult:
        """Read engine details even when the hardware summary is absent."""
        lines = Lines(command_body(output, "show crypto eli"))
        result = ShowCryptoEliResult(engines={})
        if state := lines.value(r"Hardware Encryption\s*:\s*(.+)"):
            result["hardware_encryption"] = state
        count = lines.number(r"Number of hardware crypto engines\s*=\s*(.+)")
        if count is not None:
            result["number_of_hardware_crypto_engines"] = count
        while header := lines.take(r"CryptoEngine (.+?) details:\s*state\s*=\s*(.+)"):
            if header[1] in result["engines"]:
                raise ValueError(f"Duplicate engine: {header[0]}")
            result["engines"][header[1]] = _engine(lines, header[2])
        _dh_summary(lines, result)
        _dh_usage(lines, result["engines"])
        lines.finish()
        if not result["engines"] and count != 0:
            raise ValueError("Missing crypto engine details")
        return result
