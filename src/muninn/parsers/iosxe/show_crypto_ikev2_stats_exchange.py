"""Parse IOS-XE `show crypto ikev2 stats exchange` output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._crypto_stats import statistic_lines, statistic_row
from muninn.parsers.iosxe._fields import add, blocks
from muninn.parsers.iosxe._security import Lines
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


class PayloadCounts(TypedDict):
    """Configuration payload counts."""

    tx: NotRequired[int]
    rx: NotRequired[int]


class ShowCryptoIkev2StatsExchangeResult(TypedDict):
    """IKEv2 exchange and notification counters."""

    exchanges: NotRequired[dict[MessageName, MessageCounts]]
    error_notify: NotRequired[dict[MessageName, MessageCounts]]
    other_notify: NotRequired[dict[MessageName, MessageCounts]]
    config_payload_type: NotRequired[dict[PayloadType, PayloadCounts]]
    other_counters: NotRequired[dict[CounterName, int]]


_SECTIONS = (
    r"EXCHANGES|ERROR NOTIFY|OTHER NOTIFY|CONFIG PAYLOAD TYPE\s+TX\s+RX|OTHER COUNTERS"
)


def _entries(name: str, header: str, rows: list[str]) -> dict[str, object]:
    entries: dict[str, object] = {}
    if name == "other_counters":
        lines = Lines("\n".join(rows))
        counts = lines.counts(r"(\S+)\s+")
        lines.finish()
        return dict(counts)
    fields = (
        ("tx", "rx")
        if name == "config_payload_type"
        else ("tx_req", "tx_res", "rx_req", "rx_res")
    )
    for line in rows:
        label, values = statistic_row(line, header, fields, label=r"\S+")
        add(entries, label, values, line)
    return entries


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
        lines = Lines("\n".join(statistic_lines(output)))
        columns = lines.expect(
            r"EXCHANGE/NOTIFY\s+TX\(REQ\)\s+TX\(RES\)\s+RX\(REQ\)\s+RX\(RES\)"
        )
        result: dict[str, dict[str, object]] = {}
        for heading, rows in blocks(list(lines.rows), _SECTIONS):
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
