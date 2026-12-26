"""Parser for 'show mka statistics' command on IOS-XE."""

import re
from collections.abc import Iterable
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import PLACEHOLDER
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mka_statistics import ShowMkaStatisticsResultWithNulls


class MkaSessionTotals(TypedDict, total=False):
    """Schema for the MKA Session Totals block."""

    secured: int
    fallback_secured: NotRequired[int]
    reauthentication_attempts: int
    deleted_secured: int
    keepalive_timeouts: int


class MkaCaStatistics(TypedDict, total=False):
    """Schema for the CA Statistics block."""

    pairwise_caks_derived: int
    pairwise_cak_rekeys: int
    group_caks_generated: int
    group_caks_received: int


class MkaSaStatistics(TypedDict, total=False):
    """Schema for the SA Statistics block.

    ``sak_rekeyed_as_kn_mismatch`` is emitted on some IOS-XE images and is
    omitted on platforms that do not report it.
    """

    saks_generated: int
    saks_rekeyed: int
    saks_received: int
    sak_responses_received: int
    sak_rekeyed_as_kn_mismatch: NotRequired[int]


class MkaDistributedCounters(TypedDict, total=False):
    """Schema for distributed SAK/CAK MKPDU counters."""

    distributed_sak: int
    distributed_cak: int


class MkaMkpduStatistics(TypedDict, total=False):
    """Schema for the MKPDU Statistics block."""

    mkpdus_validated_and_received: int
    mkpdus_validated_and_received_breakdown: MkaDistributedCounters
    mkpdus_transmitted: int
    mkpdus_transmitted_breakdown: MkaDistributedCounters


class MkaSessionFailures(TypedDict, total=False):
    """Schema for the Session Failures error block."""

    bring_up_failures: int
    reauthentication_failures: int
    duplicate_auth_mgr_handle: NotRequired[int]


class MkaSakFailures(TypedDict, total=False):
    """Schema for the SAK Failures error block."""

    sak_generation: int
    hash_key_generation: int
    sak_encryption_wrap: int
    sak_decryption_unwrap: int
    sak_cipher_mismatch: NotRequired[int]


class MkaCaFailures(TypedDict, total=False):
    """Schema for the CA Failures error block."""

    group_cak_generation: int
    group_cak_encryption_wrap: int
    group_cak_decryption_unwrap: int
    pairwise_cak_derivation: int
    ckn_derivation: int
    ick_derivation: int
    kek_derivation: int
    invalid_peer_macsec_capability: int


class MkaMacsecFailures(TypedDict, total=False):
    """Schema for the MACsec Failures error block."""

    rx_sc_creation: int
    tx_sc_creation: int
    rx_sa_installation: int
    tx_sa_installation: int


class MkaMkpduFailures(TypedDict, total=False):
    """Schema for the MKPDU Failures error block."""

    mkpdu_tx: int
    mkpdu_rx_icv_verification: NotRequired[int]
    mkpdu_rx_fallback_icv_verification: NotRequired[int]
    mkpdu_rx_validation: int
    mkpdu_rx_bad_peer_mn: int
    mkpdu_rx_non_recent_peerlist_mn: int


class MkaSakUseFailures(TypedDict, total=False):
    """Schema for the SAK USE Failures error block.

    This block is not present on every IOS-XE image.
    """

    sak_use_latest_kn_mismatch: int
    sak_use_latest_an_not_in_use: int


class MkaErrorCounterTotals(TypedDict, total=False):
    """Schema for the MKA Error Counter Totals section."""

    session_failures: MkaSessionFailures
    sak_failures: MkaSakFailures
    ca_failures: MkaCaFailures
    macsec_failures: MkaMacsecFailures
    mkpdu_failures: MkaMkpduFailures
    sak_use_failures: MkaSakUseFailures


class ShowMkaStatisticsResult(TypedDict, total=False):
    """Schema for 'show mka statistics' parsed output."""

    mka_session_totals: MkaSessionTotals
    ca_statistics: MkaCaStatistics
    sa_statistics: MkaSaStatistics
    mkpdu_statistics: MkaMkpduStatistics
    mka_error_counter_totals: MkaErrorCounterTotals


# Section headers (each may end with optional trailing whitespace; ``=====``
# underline rows are simply ignored as non-matching lines).
_SEC_SESSION_TOTALS = re.compile(r"^MKA\s+Session\s+Totals$", re.I)
_SEC_CA_STATS = re.compile(r"^CA\s+Statistics$", re.I)
_SEC_SA_STATS = re.compile(r"^SA\s+Statistics$", re.I)
_SEC_MKPDU_STATS = re.compile(r"^MKPDU\s+Statistics$", re.I)
_SEC_SESSION_FAIL = re.compile(
    r"^(?:MKA Error Counter Totals|Session\s+Failures)$", re.I
)
_SEC_SAK_FAIL = re.compile(r"^SAK\s+Failures$", re.I)
_SEC_CA_FAIL = re.compile(r"^CA\s+Failures$", re.I)
_SEC_MACSEC_FAIL = re.compile(r"^MACsec\s+Failures$", re.I)
_SEC_MKPDU_FAIL = re.compile(r"^MKPDU\s+Failures$", re.I)
_SEC_SAK_USE_FAIL = re.compile(r"^SAK\s+USE\s+Failures$", re.I)

# Dotted-leader counter rows: ``Label.... 12`` and quoted breakdown rows
# ``"Distributed SAK"..... 1``.
_KV_RE = re.compile(rf"^(?P<label>.+?)\.{{2,}}\s*(?:(?P<value>\d+)|{PLACEHOLDER})\s*$")
_BREAKDOWN_RE = re.compile(r'"Distributed\s+(SAK|CAK)"', re.I)


# Label -> canonical key mappings for each section. Using exact dotted-label
# matches keeps the parser robust against unknown fields and lets the schema
# stay strict.
_SESSION_TOTALS_MAP = {
    "secured": "secured",
    "fallback secured": "fallback_secured",
    "reauthentication attempts": "reauthentication_attempts",
    "deleted (secured)": "deleted_secured",
    "keepalive timeouts": "keepalive_timeouts",
}
_CA_STATS_MAP = {
    "pairwise caks derived": "pairwise_caks_derived",
    "pairwise cak rekeys": "pairwise_cak_rekeys",
    "group caks generated": "group_caks_generated",
    "group caks received": "group_caks_received",
}
_SA_STATS_MAP = {
    "saks generated": "saks_generated",
    "saks rekeyed": "saks_rekeyed",
    "saks received": "saks_received",
    "sak responses received": "sak_responses_received",
    "sak rekeyed as kn mismatch": "sak_rekeyed_as_kn_mismatch",
}
_SESSION_FAIL_MAP = {
    "bring-up failures": "bring_up_failures",
    "reauthentication failures": "reauthentication_failures",
    "duplicate auth-mgr handle": "duplicate_auth_mgr_handle",
}
_SAK_FAIL_MAP = {
    "sak generation": "sak_generation",
    "hash key generation": "hash_key_generation",
    "sak encryption/wrap": "sak_encryption_wrap",
    "sak decryption/unwrap": "sak_decryption_unwrap",
    "sak cipher mismatch": "sak_cipher_mismatch",
}
_CA_FAIL_MAP = {
    "group cak generation": "group_cak_generation",
    "group cak encryption/wrap": "group_cak_encryption_wrap",
    "group cak decryption/unwrap": "group_cak_decryption_unwrap",
    "pairwise cak derivation": "pairwise_cak_derivation",
    "ckn derivation": "ckn_derivation",
    "ick derivation": "ick_derivation",
    "kek derivation": "kek_derivation",
    "invalid peer macsec capability": "invalid_peer_macsec_capability",
}
_MACSEC_FAIL_MAP = {
    "rx sc creation": "rx_sc_creation",
    "tx sc creation": "tx_sc_creation",
    "rx sa installation": "rx_sa_installation",
    "tx sa installation": "tx_sa_installation",
}
_MKPDU_FAIL_MAP = {
    "mkpdu tx": "mkpdu_tx",
    "mkpdu rx icv verification": "mkpdu_rx_icv_verification",
    "mkpdu rx fallback icv verification": "mkpdu_rx_fallback_icv_verification",
    "mkpdu rx validation": "mkpdu_rx_validation",
    "mkpdu rx bad peer mn": "mkpdu_rx_bad_peer_mn",
    "mkpdu rx non-recent peerlist mn": "mkpdu_rx_non_recent_peerlist_mn",
}
_SAK_USE_FAIL_MAP = {
    "sak use latest kn mismatch": "sak_use_latest_kn_mismatch",
    "sak use latest an not in use": "sak_use_latest_an_not_in_use",
}

# Labels in the MKPDU Statistics block whose values are written without a
# quoted breakdown row. These represent the "total" numbers in that section.
_MKPDU_TOTALS_MAP = {
    "mkpdus validated & rx": "mkpdus_validated_and_received",
    "mkpdus transmitted": "mkpdus_transmitted",
}


class _Acc:
    """Accumulator that walks the output line-by-line tracking section state."""

    __slots__ = ("section", "mkpdu_target", "data", "strict", "seen")

    def __init__(self, *, strict: bool = False) -> None:
        self.strict = strict
        self.seen: set[tuple[str, str]] = set()
        self.section: str | None = None
        # Which MKPDU bucket the next "Distributed SAK/CAK" breakdown row goes
        # into: either ``mkpdus_validated_and_received_breakdown`` or
        # ``mkpdus_transmitted_breakdown``.
        self.mkpdu_target: str | None = None
        self.data: dict[str, dict[str, int | dict[str, int]]] = {}

    def feed(self, raw: str) -> None:
        line = raw.strip()
        if not line or line == "MKA Global Statistics" or re.fullmatch("=+", line):
            return
        if self._maybe_switch_section(line):
            return
        m = _KV_RE.match(line)
        if not m:
            if self.strict:
                raise ValueError(f"Invalid MKA counter: {line}")
            return
        if not self.strict and not m["value"]:
            return
        label = m["label"].strip().lower()
        value = int(m["value"]) if m["value"] else None
        if breakdown := _BREAKDOWN_RE.fullmatch(label):
            self._breakdown("distributed_" + breakdown[1], value, line)
        else:
            self._record(label, value, line)

    def _maybe_switch_section(self, line: str) -> bool:
        for section, pattern in _SECTION_HEADERS:
            if pattern.match(line):
                self.section = section
                self.mkpdu_target = None
                return True
        return False

    def _breakdown(self, key: str, value: int | None, line: str) -> None:
        if self.mkpdu_target is None:
            if self.strict:
                raise ValueError(f"Unattached MKA breakdown: {line}")
            return
        self._check_duplicate(self.mkpdu_target, key, line)
        if value is None:
            return
        section = self.data.setdefault("mkpdu_statistics", {})
        bucket = section.setdefault(self.mkpdu_target, {})
        if isinstance(bucket, dict):
            bucket[key] = value

    def _check_duplicate(self, section: str, key: str, line: str) -> None:
        if self.strict:
            if (section, key) in self.seen:
                raise ValueError(f"Duplicate MKA counter: {line}")
            self.seen.add((section, key))

    def _record(self, label: str, value: int | None, line: str) -> None:
        if self.section is None or not (
            key := _SECTION_FIELD_MAPS[self.section].get(label)
        ):
            if self.strict:
                raise ValueError(f"Unknown MKA counter: {line}")
            return
        self._check_duplicate(self.section, key, line)
        if value is not None:
            self.data.setdefault(self.section, {})[key] = value
        if self.section == "mkpdu_statistics":
            self.mkpdu_target = f"{key}_breakdown"

    def result(self) -> ShowMkaStatisticsResult:
        if not self.data:
            msg = "No MKA statistics parsed from input"
            raise ValueError(msg)
        return _build_result(self.data)


_SECTION_HEADERS: list[tuple[str, re.Pattern[str]]] = [
    ("mka_session_totals", _SEC_SESSION_TOTALS),
    ("ca_statistics", _SEC_CA_STATS),
    ("sa_statistics", _SEC_SA_STATS),
    ("mkpdu_statistics", _SEC_MKPDU_STATS),
    ("session_failures", _SEC_SESSION_FAIL),
    ("sak_failures", _SEC_SAK_FAIL),
    ("ca_failures", _SEC_CA_FAIL),
    ("macsec_failures", _SEC_MACSEC_FAIL),
    ("mkpdu_failures", _SEC_MKPDU_FAIL),
    ("sak_use_failures", _SEC_SAK_USE_FAIL),
]


_SECTION_FIELD_MAPS: dict[str, dict[str, str]] = {
    "mka_session_totals": _SESSION_TOTALS_MAP,
    "ca_statistics": _CA_STATS_MAP,
    "sa_statistics": _SA_STATS_MAP,
    "mkpdu_statistics": _MKPDU_TOTALS_MAP,
    "session_failures": _SESSION_FAIL_MAP,
    "sak_failures": _SAK_FAIL_MAP,
    "ca_failures": _CA_FAIL_MAP,
    "macsec_failures": _MACSEC_FAIL_MAP,
    "mkpdu_failures": _MKPDU_FAIL_MAP,
    "sak_use_failures": _SAK_USE_FAIL_MAP,
}


def _build_result(
    data: dict[str, dict[str, int | dict[str, int]]],
) -> ShowMkaStatisticsResult:
    """Assemble the final TypedDict result from accumulated section data."""
    result: dict[str, object] = {
        key: value for key, value in data.items() if not key.endswith("_failures")
    }
    failures = {key: value for key, value in data.items() if key.endswith("_failures")}
    if failures:
        result["mka_error_counter_totals"] = failures
    return cast(ShowMkaStatisticsResult, result)


def parse_statistics(
    rows: Iterable[str], *, strict: bool = False
) -> ShowMkaStatisticsResult:
    """Read the counters shared by MKA statistics and summary."""
    acc = _Acc(strict=strict)
    for row in rows:
        acc.feed(row)
    return acc.result()


@register(OS.CISCO_IOSXE, "show mka statistics")
class ShowMkaStatisticsParser(
    BaseParser[ShowMkaStatisticsResult, "ShowMkaStatisticsResultWithNulls"]
):
    """Parser for 'show mka statistics' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MACSEC})

    @classmethod
    def parse(cls, output: str) -> ShowMkaStatisticsResult:
        """Parse 'show mka statistics' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed MKA global and error statistics.

        Raises:
            ValueError: If the output cannot be parsed.
        """
        return parse_statistics(output.splitlines())
