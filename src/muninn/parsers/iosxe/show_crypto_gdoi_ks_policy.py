"""IOS-XE GDOI key server policies and lifetimes."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._gdoi import (
    GdoiLines,
    GroupName,
    KeyServerAddress,
    Spi,
    expect_header,
    fields,
    insert,
    present,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_gdoi_ks_policy import (
        ShowCryptoGdoiKsPolicyResultWithNulls,
    )


class Lifetime(TypedDict, total=False):
    """Key lifetime and rekey timer as reported by the server."""

    orig_life_seconds: int
    remaining_life_seconds: int
    time_to_rekey_seconds: int | str


class KekPolicy(Lifetime, total=False):
    """Key encryption and acknowledgement parameters."""

    transport_type: str
    spi: str
    management_alg: str
    encrypt_alg: str
    crypto_iv_length: int
    key_size: int
    sig_hash_algorithm: str
    sig_key_length: int
    sig_size: int
    sig_key_name: str
    acknowledgement: str


class TekPolicy(Lifetime, total=False):
    """Traffic encryption and anti-replay parameters."""

    encaps: str
    access_list: str
    transform: str
    alg_key_size: int
    sig_key_size: int
    tek_life_seconds: int
    elapsed_time_seconds: int
    override_life_seconds: int
    antireplay_window_size: int


class ServerPolicy(TypedDict, total=False):
    """Policies for one key server."""

    server_handle: str
    number_of_teks: int
    seq_num: int
    kek_policy: KekPolicy
    tek_policies: dict[Spi, TekPolicy]


class PolicyGroup(TypedDict):
    """Group handle and policies by key server."""

    group_handle: NotRequired[str]
    servers: dict[KeyServerAddress, ServerPolicy]


class ShowCryptoGdoiKsPolicyResult(TypedDict):
    """Key server policies by GDOI group."""

    groups: dict[GroupName, PolicyGroup]


_LIFETIMES = {
    "orig life(sec)": "orig_life_seconds",
    "remaining life(sec)": "remaining_life_seconds",
}
# A full first column can touch the second label. Keep the two longer
# "key size" labels intact and still flag unfamiliar padded columns.
_COLUMN = (
    r"(?:\s+|(?<=\S))(?=(?:Seq num|encrypt alg|(?<!sig )(?<!alg )key size|"
    r"remaining life\(sec\)|sig key length|sig key size|elapsed time\(sec\)|"
    r"antireplay window size)\s*:)"
    r"|(?<=[^:\s])\s{2,}(?=[A-Za-z][^:]*:)"
)


def _kek(lines: GdoiLines, transport: str) -> KekPolicy:
    policy = cast(
        KekPolicy,
        fields(
            lines,
            {
                "spi": "spi",
                "management alg": "management_alg",
                "encrypt alg": "encrypt_alg",
                "sig hash algorithm": "sig_hash_algorithm",
                "sig key name": "sig_key_name",
                "acknowledgement": "acknowledgement",
            },
            {
                **_LIFETIMES,
                "crypto iv length": "crypto_iv_length",
                "key size": "key_size",
                "sig key length": "sig_key_length",
                "sig size": "sig_size",
            },
            separator=_COLUMN,
            timers={"time to rekey (sec)": "time_to_rekey_seconds"},
        ),
    )
    if present(transport):
        policy["transport_type"] = transport
    return policy


def _tek(lines: GdoiLines, encaps: str) -> TekPolicy:
    policy = cast(
        TekPolicy,
        fields(
            lines,
            {
                "access-list": "access_list",
                "transform": "transform",
            },
            {
                **_LIFETIMES,
                "alg key size": "alg_key_size",
                "sig key size": "sig_key_size",
                "tek life(sec)": "tek_life_seconds",
                "elapsed time(sec)": "elapsed_time_seconds",
                "override life(sec)": "override_life_seconds",
                "antireplay window size": "antireplay_window_size",
            },
            separator=_COLUMN,
            timers={"time to rekey (sec)": "time_to_rekey_seconds"},
        ),
    )
    if present(encaps):
        policy["encaps"] = encaps
    return policy


def _server(lines: GdoiLines, handle: str) -> ServerPolicy:
    policy = cast(
        ServerPolicy,
        fields(
            lines,
            {},
            {
                "# of teks": "number_of_teks",
                "Seq num": "seq_num",
            },
            separator=_COLUMN,
        ),
    )
    if present(handle):
        policy["server_handle"] = handle
    if kek := lines.take(r"KEK POLICY \(transport type\s*:\s*(.+)\)"):
        policy["kek_policy"] = _kek(lines, kek[1])
    while tek := lines.take(r"TEK POLICY \(encaps\s*:\s*(.+)\)"):
        spi = lines.expect(r"spi\s*:\s*(0x[\da-fA-F]+)")
        policies = policy.setdefault("tek_policies", {})
        insert(policies, spi[1], _tek(lines, tek[1]), spi[0])
    return policy


@register(OS.CISCO_IOSXE, "show crypto gdoi ks policy")
class ShowCryptoGdoiKsPolicyParser(
    BaseParser[ShowCryptoGdoiKsPolicyResult, "ShowCryptoGdoiKsPolicyResultWithNulls"]
):
    """Parse IOS-XE show crypto gdoi ks policy output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoGdoiKsPolicyResult:
        """Keep overlapping traffic keys distinct by SPI."""
        lines = GdoiLines(output, cls.command)
        lines.expect("Key Server Policy:")
        groups: dict[str, PolicyGroup] = {}
        while lines.next_line:
            row = expect_header(
                lines,
                r"For group (\S+) \(handle: (\S+)\) server (\S+) \(handle: (\S+)\):",
            )
            name, handle, server, server_handle = row.groups()
            group = groups.setdefault(name, {"servers": {}})
            if present(handle) and group.setdefault("group_handle", handle) != handle:
                raise ValueError(f"Conflicting group handle: {row[0]}")
            insert(group["servers"], server, _server(lines, server_handle), row[0])
        if not groups:
            raise ValueError("No GDOI server policies")
        return {"groups": groups}
