"""Parse IOS-XE `show crypto ikev2 stats exchange` output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._crypto_stats import statistic_lines, statistic_row
from muninn.parsers.iosxe._fields import add, blocks
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_ikev2_stats_exchange import (
        ShowCryptoIkev2StatsExchangeResultWithNulls,
    )


MessageName = Annotated[str, SchemaDoc("Exchange or notification name.")]
PayloadType = Annotated[str, SchemaDoc("Configuration payload type.")]
CounterName = Annotated[str, SchemaDoc("Other IKEv2 counter name.")]


class MessageCounts(TypedDict):
    """Requests and responses sent and received."""

    tx_req: NotRequired[int]
    tx_res: NotRequired[int]
    rx_req: NotRequired[int]
    rx_res: NotRequired[int]
    rtx_req: NotRequired[int]
    rtx_res: NotRequired[int]
    rrx_req: NotRequired[int]
    rrx_res: NotRequired[int]


class PayloadCounts(TypedDict):
    """Configuration payload counts."""

    tx: NotRequired[int]
    rx: NotRequired[int]
    rtx: NotRequired[int]
    rrx: NotRequired[int]


class ShowCryptoIkev2StatsExchangeResult(TypedDict):
    """IKEv2 exchange and notification counters."""

    exchanges: NotRequired[dict[MessageName, MessageCounts]]
    error_notify: NotRequired[dict[MessageName, MessageCounts]]
    other_notify: NotRequired[dict[MessageName, MessageCounts]]
    config_payload_type: NotRequired[dict[PayloadType, PayloadCounts]]
    other_counters: NotRequired[dict[CounterName, int]]
    other_counters_rtx: NotRequired[dict[CounterName, int]]


_SECTIONS = (
    r"EXCHANGES|ERROR NOTIFY|OTHER NOTIFY|CONFIG PAYLOAD TYPE\s+TX\s+RX"
    r"(?:\s+RTX\s+RRX)?|OTHER COUNTERS(?:\s+TX\s+RTX)?"
)


def _entries(name: str, header: str, rows: list[str]) -> dict[str, object]:
    entries: dict[str, object] = {}
    if name == "config_payload_type":
        fields = ("tx", "rx", "rtx", "rrx") if header.endswith("RRX") else ("tx", "rx")
    else:
        fields = ("tx_req", "tx_res", "rx_req", "rx_res")
        if header.endswith("RRX(RES)"):
            fields += ("rtx_req", "rtx_res", "rrx_req", "rrx_res")
    for line in rows:
        label, values = statistic_row(line, header, fields, label=r"\S+")
        add(entries, label, values, line)
    return entries


def _other_counters(
    result: dict[str, dict[str, object]], header: str, rows: list[str]
) -> None:
    if header == "OTHER COUNTERS":
        lines = Lines("\n".join(rows))
        counts = lines.counts(r"(\S+)\s+")
        lines.finish()
        add(result, "other_counters", dict[str, object](counts), header)
        return

    tx: dict[str, object] = {}
    rtx: dict[str, object] = {}
    seen: set[str] = set()
    for line in rows:
        name, values = statistic_row(line, header, ("tx", "rtx"), label=r"\S+")
        if name in seen:
            raise ValueError(f"Duplicate counter: {line}")
        seen.add(name)
        if "tx" in values:
            tx[name] = values["tx"]
        if "rtx" in values:
            rtx[name] = values["rtx"]
    add(result, "other_counters", tx, header)
    add(result, "other_counters_rtx", rtx, header)


@register(OS.CISCO_IOSXE, "show crypto ikev2 stats exchange")
class ShowCryptoIkev2StatsExchangeParser(
    BaseParser[
        ShowCryptoIkev2StatsExchangeResult,
        "ShowCryptoIkev2StatsExchangeResultWithNulls",
    ]
):
    """Read show crypto ikev2 stats exchange output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIkev2StatsExchangeResult:
        """Parse the CLI output."""
        lines = Lines.from_rows(
            [
                row.strip()
                for row in statistic_lines(output)
                if not SEPARATOR_DASH_RE.fullmatch(row.strip())
            ]
        )
        columns = lines.expect(
            r"EXCHANGE/NOTIFY\s+TX\(REQ\)\s+TX\(RES\)\s+RX\(REQ\)\s+RX\(RES\)"
            r"(?:\s+RTX\(REQ\)\s+RTX\(RES\)\s+RRX\(REQ\)\s+RRX\(RES\))?"
        )
        result: dict[str, dict[str, object]] = {}
        for heading, rows in blocks(list(lines.rows), _SECTIONS):
            if heading[0].startswith("OTHER COUNTERS"):
                _other_counters(result, heading[0], rows)
                continue
            if heading[0].startswith("CONFIG PAYLOAD TYPE"):
                name = "config_payload_type"
                header = heading[0]
            else:
                name = heading[0].lower().replace(" ", "_")
                header = columns[0]
            add(result, name, _entries(name, header, rows), heading[0])
        if not any(result.values()):
            raise ValueError("Missing exchange counters")
        return cast(ShowCryptoIkev2StatsExchangeResult, result)
