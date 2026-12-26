"""IOS-XE GDOI rekey SA database statistics and KEK policies."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._gdoi import GdoiLines, Spi, fields, insert, number, present
from muninn.parsers.iosxe.show_crypto_gdoi_gm import read_endpoints
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_gdoi_rekey_sa_detail import (
        ShowCryptoGdoiRekeySaDetailResultWithNulls,
    )


class DatabaseStats(TypedDict, total=False):
    """KEK SA database counters."""

    num_active: int
    num_malloc: int
    num_free: int


class KekPolicy(TypedDict, total=False):
    """Rekey endpoints, algorithms, and connection state for one SPI."""

    transport_type: str
    local_address: str
    local_port: int
    remote_address: str
    remote_port: int
    management_alg: str
    encrypt_alg: str
    crypto_iv_length: int
    key_size: int
    orig_life_seconds: int | str
    sig_hash_algorithm: str
    sig_key_length: int
    sig_size: int
    acknowledgement: str
    ike_version: str
    conn_id: str
    seq_num: int
    prev_seq_num: int
    handle: str
    interface: str
    group_name: str


class ShowCryptoGdoiRekeySaDetailResult(TypedDict):
    """Database statistics and policies by SPI."""

    kek_sa_db_stats: DatabaseStats
    kek_policies: NotRequired[dict[Spi, KekPolicy]]


def _stats(lines: GdoiLines) -> DatabaseStats:
    lines.expect("KEK SA DB STATS:")
    stats: dict[str, int] = {}
    seen: set[str] = set()
    while row := lines.take(r"(num_active|num_malloc|num_free)\s*=\s*(.*)"):
        if row[1] in seen:
            raise ValueError(f"Duplicate KEK counter: {row[0]}")
        seen.add(row[1])
        if present(row[2]):
            stats[row[1]] = number(row[2], row[0])
    if not stats:
        raise ValueError(f"Missing KEK database counters: {lines.next_line}")
    return cast(DatabaseStats, stats)


# The first value may be empty or occupy the entire padded column.
_COLUMN = (
    r"\s+(?=(?:encrypt alg|key size|sig key length|prev seq num)\s*:)"
    r"|(?<=[^\s:])\s{2,}(?=[^\s:][^:]*:)"
)


def _policy(lines: GdoiLines, policy: KekPolicy) -> None:
    algorithms = fields(
        lines,
        {
            "management alg": "management_alg",
            "encrypt alg": "encrypt_alg",
            "sig hash algorithm": "sig_hash_algorithm",
            "acknowledgement": "acknowledgement",
        },
        {
            "crypto iv length": "crypto_iv_length",
            "key size": "key_size",
            "sig key length": "sig_key_length",
            "sig size": "sig_size",
        },
        separator=_COLUMN,
        timers={"orig life(sec)": "orig_life_seconds"},
    )
    policy.update(cast(KekPolicy, algorithms))
    if conn := lines.take(r"conn_id \((.+)\)\s*:\s*(.*)"):
        if present(conn[1]):
            policy["ike_version"] = conn[1]
        if present(conn[2]):
            policy["conn_id"] = conn[2]
    sequence = fields(
        lines,
        {"handle": "handle"},
        {"seq num": "seq_num", "prev seq num": "prev_seq_num"},
        separator=_COLUMN,
    )
    policy.update(cast(KekPolicy, sequence))
    if interface := lines.value(r"Interface\s*:\s*(.*)"):
        policy["interface"] = canonical_interface_name(interface, os=OS.CISCO_IOSXE)
    if name := lines.value(r"Group Name\s*:\s*(.*)"):
        policy["group_name"] = name


@register(OS.CISCO_IOSXE, "show crypto gdoi rekey sa detail")
class ShowCryptoGdoiRekeySaDetailParser(
    BaseParser[
        ShowCryptoGdoiRekeySaDetailResult, "ShowCryptoGdoiRekeySaDetailResultWithNulls"
    ]
):
    """Parse the detailed GDOI rekey database."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoGdoiRekeySaDetailResult:
        """Keep separate policies for overlapping associations."""
        lines = GdoiLines(output, cls.command)
        result = ShowCryptoGdoiRekeySaDetailResult(kek_sa_db_stats=_stats(lines))
        while lines.rows:
            header = lines.expect(r"KEK POLICY \(transport type\s*:\s*(.+)\)")
            policy = cast(KekPolicy, read_endpoints(lines))
            if present(header[1]):
                policy["transport_type"] = header[1]
            spi = lines.expect(r"spi\s*:\s*(0x[\da-fA-F]+)")
            _policy(lines, policy)
            insert(result.setdefault("kek_policies", {}), spi[1], policy, spi[0])
        return result
