"""Parse IOS-XE show mdns-sd summary output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._multicast import counter, unset
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mdns_sd_summary import (
        ShowMdnsSdSummaryResultWithNulls,
    )


class Timer(TypedDict, total=False):
    """Timer state or interval and any explicit default annotation."""

    state: str
    seconds: int
    default: bool


class ShowMdnsSdSummaryResult(TypedDict, total=False):
    """Global mDNS gateway configuration, timers, and SDG status."""

    mdns_gateway: str
    rate_limit_pps: int
    rate_limit_mode: str
    airprint_helper: str
    mode: str
    sdg_agent_ip: str
    source_interface: str
    cache_sync_periodicity_minutes: int
    cache_sync_periodicity_mode: str
    active_response_timer: Timer
    active_query_timer: str
    active_query_timer_minutes: int
    active_query_timer_mode: str
    mdns_query_type: str
    service_enumeration_period: str
    sso: str
    service_record_ttl: str
    ingress_client_query_suppression: str
    service_receiver_purge_timer: Timer
    query_response_mode: str
    any_query_forward: str
    next_advertisement_to_sdg: str
    next_query_to_sdg: str
    remote_cache: str
    remote_cache_max_limit: int
    remote_cache_max_limit_default: bool
    remote_cache_purge_timer: Timer


_LABELS = {
    "mDNS Gateway": "mdns_gateway",
    "Rate Limit PPS": "rate_limit_pps",
    "Rate Limit Mode": "rate_limit_mode",
    "AirPrint Helper": "airprint_helper",
    "Mode": "mode",
    "SDG Agent IP": "sdg_agent_ip",
    "Source Interface": "source_interface",
    "Cache-Sync Periodicity Minutes": "cache_sync_periodicity_minutes",
    "Cache-Sync Periodicity Mode": "cache_sync_periodicity_mode",
    "Active Response Timer": "active_response_timer",
    "Active Query Timer": "active_query_timer",
    "Active Query Timer Minutes": "active_query_timer_minutes",
    "Active Query Timer Mode": "active_query_timer_mode",
    "mDNS Query Type": "mdns_query_type",
    "Service Enumeration period": "service_enumeration_period",
    "SSO": "sso",
    "Service Record TTL": "service_record_ttl",
    "Ingress-client query-suppression": "ingress_client_query_suppression",
    "Service Receiver Purge Timer": "service_receiver_purge_timer",
    "Query Response Mode": "query_response_mode",
    "ANY Query Forward": "any_query_forward",
    "Next Advertisement to SDG": "next_advertisement_to_sdg",
    "Next Query to SDG": "next_query_to_sdg",
    "Remote cache": "remote_cache",
    "Remote cache max limit": "remote_cache_max_limit",
    "Remote cache purge timer": "remote_cache_purge_timer",
}
_INTEGERS = {
    "rate_limit_pps",
    "cache_sync_periodicity_minutes",
    "active_query_timer_minutes",
}
_TIMERS = {
    "active_response_timer",
    "service_receiver_purge_timer",
    "remote_cache_purge_timer",
}


def _timer(value: str, line: str) -> Timer:
    timer = Timer()
    if value.endswith(" (default)"):
        timer["default"] = True
        value = value.removesuffix(" (default)")
    if match := re.fullmatch(r"(.+?)\s*(?:sec|Seconds)", value):
        if (seconds := counter(match[1], line)) is not None:
            timer["seconds"] = seconds
    elif unset(value):
        return timer
    elif value[0].isdigit():
        raise ValueError(f"Invalid mDNS timer: {line}")
    else:
        timer["state"] = value
    return timer


def _setting(fields: dict[str, object], key: str, value: str, line: str) -> None:
    if key in _TIMERS:
        if timer := _timer(value, line):
            fields[key] = timer
    elif key == "source_interface":
        fields[key] = canonical_interface_name(value, os=OS.CISCO_IOSXE)
    elif key == "remote_cache_max_limit":
        if value.endswith(" (default)"):
            fields["remote_cache_max_limit_default"] = True
        limit = counter(value.removesuffix(" (default)"), line)
        if limit is not None:
            fields[key] = limit
    elif key in _INTEGERS:
        fields[key] = counter(value, line)
    else:
        fields[key] = value


@register(OS.CISCO_IOSXE, "show mdns-sd summary")
class ShowMdnsSdSummaryParser(
    BaseParser[ShowMdnsSdSummaryResult, "ShowMdnsSdSummaryResultWithNulls"]
):
    """Parse show mdns-sd summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowMdnsSdSummaryResult:
        """Read gateway fields in the order reported by each software version."""
        lines = cli_lines(output)
        if not lines or lines[0] != "Global mDNS Gateway":
            raise ValueError(f"Expected global mDNS gateway: {lines[:1]}")
        fields: dict[str, object] = {}
        seen: set[str] = set()
        for line in lines[1:]:
            if re.fullmatch("=+", line):
                continue
            label, sep, value = line.partition(":")
            key = _LABELS.get(label.strip())
            if not key or not sep or key in seen:
                raise ValueError(f"Invalid or duplicate gateway field: {line}")
            seen.add(key)
            if not unset(value.strip()):
                _setting(fields, key, value.strip(), line)
        if not fields:
            raise ValueError("Missing gateway fields")
        return cast(ShowMdnsSdSummaryResult, fields)
