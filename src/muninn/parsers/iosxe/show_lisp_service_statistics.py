"""Parse IOS-XE LISP instance service statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    blocks,
    counter_value,
    is_placeholder,
)
from muninn.parsers.iosxe._security import IP_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._lisp_reports import NAME, SERVICE, heading, match_row, reports, table_rows
from ._lisp_tables import InstanceId, RouterId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_service_statistics import (
        ShowLispServiceStatisticsResultWithNulls,
    )

PeerAddress = Annotated[str, SchemaDoc("Map-resolver or map-server address.")]


class Traffic(TypedDict, total=False):
    """Packets or records in each direction."""

    inbound: int
    outbound: int


class Intervals(TypedDict, total=False):
    """Measurements over the three printed time windows."""

    five_seconds: int
    one_minute: int
    five_minutes: int


class Expired(TypedDict, total=False):
    """Expiration reasons for Map-Requests."""

    on_queue: int
    no_reply: int


class Drops(TypedDict, total=False):
    """DDT ITR Map-Request drops and their reported causes."""

    dropped: int
    nonce_collision: int
    bad_xtr_nonce: int


class Changes(TypedDict, total=False):
    """Cache entry changes."""

    created: int
    deleted: int


class Forwarded(TypedDict, total=False):
    """Forwarding count and accompanying drops."""

    count: int
    dropped: int


class PublishSubscribe(TypedDict, total=False):
    """Publish and subscribe traffic."""

    subscription_request_records: Traffic
    iid_subscription_requests: Traffic
    pub_refresh_subscription_requests: Traffic
    policy_subscription_requests: Traffic
    subscription_request_failures: Traffic
    subscription_status_records: Traffic
    end_of_publication_records: Traffic
    subscription_rejected_records: Traffic
    subscription_removed_records: Traffic
    subscription_status_failures: Traffic
    solicit_subscription_records: Traffic
    solicit_subscription_failures: Traffic
    publication_records: Traffic
    publication_failures: Traffic


class EidControl(TypedDict, total=False):
    """EID control packet counts."""

    map_requests: Traffic
    map_requests_in: Intervals
    encapsulated_map_requests: Traffic
    rloc_probe_map_requests: Traffic
    smr_based_map_requests: Traffic
    extranet_smr_cross_iid_map_requests_in: int
    map_requests_expired: Expired
    map_resolver_map_requests_forwarded: int
    map_server_map_requests_forwarded: int
    map_reply_records: Traffic
    authoritative_records: Traffic
    non_authoritative_records: Traffic
    negative_records: Traffic
    rloc_probe_records: Traffic
    map_server_proxy_reply_records_out: int
    wlc_map_subscribe_records: Traffic
    map_subscribe_failures: Traffic
    wlc_map_unsubscribe_records: Traffic
    map_unsubscribe_failures: Traffic
    map_register_records: Traffic
    map_registers_in: Intervals
    map_server_af_disabled: int
    not_valid_site_eid_prefix: int
    map_register_authentication_failures: int
    disallowed_locators: int
    miscellaneous: int
    wlc_map_register_records: Traffic
    wlc_ap_map_register: Traffic
    wlc_client_map_register: Traffic
    wlc_map_register_failures: Traffic
    map_notify_records: Traffic
    map_notify_authentication_failures: int
    wlc_map_notify_records: Traffic
    wlc_ap_map_notify: Traffic
    wlc_client_map_notify: Traffic
    wlc_map_notify_failures: Traffic
    publish_subscribe: PublishSubscribe


class EidErrors(TypedDict, total=False):
    """EID errors and dropped requests."""

    mapping_record_ttl_alerts: int
    map_request_invalid_source_rloc_drops: int
    map_register_invalid_source_rloc_drops: int
    ddt_requests_failed: int
    ddt_itr_map_requests_dropped: Drops


class Cache(TypedDict, total=False):
    """Cache activity and limits."""

    entries: Changes
    full: str
    entry_limit: int
    nsf_replay_entry_count: int
    nsf_cef_replay_entry_count: int
    eid_prefixes_in_map_cache: int
    native_eid_forward_entries: int
    unknown_eid_forward_entries: int
    rloc_watch_skips: int
    rejected_eid_prefixes: int
    signal_suppression_count: int
    time_since_suppression_change: str
    negative_entries_in_map_cache: int
    rlocs_in_map_cache: int
    rlocs_as_last_resort_source: int
    average_rlocs_per_eid_prefix: int
    policy_active_entries: int
    idle_entries: int


class Forwarding(TypedDict, total=False):
    """Forwarding counters with separately reported drops."""

    data_signals_processed: Forwarded
    reachability_reports: Forwarded
    smr_signals_dropped: int


class RlocControl(TypedDict, total=False):
    """RLOC control packet counts."""

    rtr_map_requests_forwarded: int
    rtr_map_notifies_forwarded: int
    ddt_map_requests: Traffic
    ddt_map_referrals: Traffic


class RlocErrors(TypedDict, total=False):
    """RLOC format errors."""

    map_request_format_errors: int
    map_reply_format_errors: int
    map_referral_format_errors: int


class MiscErrors(TypedDict, total=False):
    """Miscellaneous packet drops."""

    invalid_ip_version_drops: int
    invalid_ip_header_drops: int
    invalid_ip_proto_field_drops: int
    invalid_packet_size_drops: int
    invalid_lisp_control_port_drops: int
    invalid_lisp_checksum_drops: int
    unsupported_lisp_packet_type_drops: int
    unknown_packet_drops: int


class Resolver(TypedDict, total=False):
    """ITR map-resolver replies and request counters."""

    last_reply: str
    metric: int
    requests_sent: int
    positive: int
    negative: int
    no_reply: int
    average_rtt: Intervals


class Server(TypedDict, total=False):
    """ETR map-server round-trip measurements."""

    average_rtt: Intervals


class Eid(TypedDict, total=False):
    """Instance EID statistics and optional peer tables."""

    last_cleared: str
    control_packets: EidControl
    errors: EidErrors
    cache_related: Cache
    forwarding: Forwarding
    itr_map_resolvers: dict[PeerAddress, Resolver]
    etr_map_servers: dict[PeerAddress, Server]


class Rloc(TypedDict, total=False):
    """Routing locator packet statistics."""

    last_cleared: str
    control_packets: RlocControl
    errors: RlocErrors


class Miscellaneous(TypedDict, total=False):
    """Miscellaneous statistics and clearing time."""

    last_cleared: str
    errors: MiscErrors


class Statistics(TypedDict):
    """Statistics accompanying one EID instance report."""

    eid: Eid
    rloc: NotRequired[Rloc]
    miscellaneous: NotRequired[Miscellaneous]


class Router(TypedDict, total=False):
    """All-instance statistics or individual instance reports."""

    instances: dict[InstanceId, Statistics]
    statistics: Statistics


class ShowLispServiceStatisticsResult(TypedDict, total=False):
    """Service statistics by optional router and instance ID."""

    routers: dict[RouterId, Router]
    statistics: Statistics
    instances: dict[InstanceId, Statistics]


_PUBLISH_SUBSCRIBE = {
    "Subscription Request records in/out": "subscription_request_records",
    "IID subscription requests in/out": "iid_subscription_requests",
    "Pub-refresh subscription requests in/out": "pub_refresh_subscription_requests",
    "Policy subscription requests in/out": "policy_subscription_requests",
    "Subscription Request failures in/out": "subscription_request_failures",
    "Subscription Status records in/out": "subscription_status_records",
    "End of Publication records in/out": "end_of_publication_records",
    "Subscription rejected records in/out": "subscription_rejected_records",
    "Subscription removed records in/out": "subscription_removed_records",
    "Subscription Status failures in/out": "subscription_status_failures",
    "Solicit Subscription records in/out": "solicit_subscription_records",
    "Solicit Subscription failures in/out": "solicit_subscription_failures",
    "Publication records in/out": "publication_records",
    "Publication failures in/out": "publication_failures",
}

_EID_CONTROL = {
    "Map-Requests in/out": "map_requests",
    "Map-Requests in (5 sec/1 min/5 min)": "map_requests_in",
    "Encapsulated Map-Requests in/out": "encapsulated_map_requests",
    "RLOC-probe Map-Requests in/out": "rloc_probe_map_requests",
    "SMR-based Map-Requests in/out": "smr_based_map_requests",
    "Extranet SMR cross-IID Map-Requests in": "extranet_smr_cross_iid_map_requests_in",
    "Map-Requests expired on-queue/no-reply": "map_requests_expired",
    "Map-Resolver Map-Requests forwarded": "map_resolver_map_requests_forwarded",
    "Map-Server Map-Requests forwarded": "map_server_map_requests_forwarded",
    "Map-Reply records in/out": "map_reply_records",
    "Authoritative records in/out": "authoritative_records",
    "Non-authoritative records in/out": "non_authoritative_records",
    "Negative records in/out": "negative_records",
    "RLOC-probe records in/out": "rloc_probe_records",
    "Map-Server Proxy-Reply records out": "map_server_proxy_reply_records_out",
    "WLC Map-Subscribe records in/out": "wlc_map_subscribe_records",
    "Map-Subscribe failures in/out": "map_subscribe_failures",
    "WLC Map-Unsubscribe records in/out": "wlc_map_unsubscribe_records",
    "Map-Unsubscribe failures in/out": "map_unsubscribe_failures",
    "Map-Register records in/out": "map_register_records",
    "Map-Registers in (5 sec/1 min/5 min)": "map_registers_in",
    "Map-Server AF disabled": "map_server_af_disabled",
    "Not valid site eid prefix": "not_valid_site_eid_prefix",
    "Map-Register Authentication failures": "map_register_authentication_failures",
    "Disallowed locators": "disallowed_locators",
    "Miscellaneous": "miscellaneous",
    "WLC Map-Register records in/out": "wlc_map_register_records",
    "WLC AP Map-Register in/out": "wlc_ap_map_register",
    "WLC Client Map-Register in/out": "wlc_client_map_register",
    "WLC Map-Register failures in/out": "wlc_map_register_failures",
    "Map-Notify records in/out": "map_notify_records",
    "Map-Notify Authentication failures": "map_notify_authentication_failures",
    "WLC Map-Notify records in/out": "wlc_map_notify_records",
    "WLC AP Map-Notify in/out": "wlc_ap_map_notify",
    "WLC Client Map-Notify in/out": "wlc_client_map_notify",
    "WLC Map-Notify failures in/out": "wlc_map_notify_failures",
}

_EID_ERRORS = {
    "Mapping record TTL alerts": "mapping_record_ttl_alerts",
    "Map-Request invalid source rloc drops": "map_request_invalid_source_rloc_drops",
    "Map-Register invalid source rloc drops": "map_register_invalid_source_rloc_drops",
    "DDT Requests failed": "ddt_requests_failed",
    "DDT ITR Map-Requests dropped": "ddt_itr_map_requests_dropped",
}

_CACHE = {
    "Cache entries created/deleted": "entries",
    "Cache full": "full",
    "Cache entry limit": "entry_limit",
    "NSF replay entry count": "nsf_replay_entry_count",
    "NSF CEF replay entry count": "nsf_cef_replay_entry_count",
    "Number of EID-prefixes in map-cache": "eid_prefixes_in_map_cache",
    "Number of native EID forward entries": "native_eid_forward_entries",
    "Number of unknown EID forward entries": "unknown_eid_forward_entries",
    "Number of mappings skipped due to RLOC watch": "rloc_watch_skips",
    "Number of rejected EID-prefixes due to limit": "rejected_eid_prefixes",
    "Number of times signal suppression was turned on": "signal_suppression_count",
    "Time since last signal suppressed change": "time_since_suppression_change",
    "Number of negative entries in map-cache": "negative_entries_in_map_cache",
    "Total number of RLOCs in map-cache": "rlocs_in_map_cache",
    "Total number of RLOCs as last resort source": "rlocs_as_last_resort_source",
    "Average RLOCs per EID-prefix": "average_rlocs_per_eid_prefix",
    "Policy active entries": "policy_active_entries",
    "Idle entries": "idle_entries",
}

_FORWARDING = {
    "Number of data signals processed": "data_signals_processed",
    "Number of reachability reports": "reachability_reports",
    "Number of SMR signals dropped": "smr_signals_dropped",
}

_RLOC_CONTROL = {
    "RTR Map-Requests forwarded": "rtr_map_requests_forwarded",
    "RTR Map-Notifies forwarded": "rtr_map_notifies_forwarded",
    "DDT-Map-Requests in/out": "ddt_map_requests",
    "DDT-Map-Referrals in/out": "ddt_map_referrals",
}

_RLOC_ERRORS = {
    "Map-Request format errors": "map_request_format_errors",
    "Map-Reply format errors": "map_reply_format_errors",
    "Map-Referral format errors": "map_referral_format_errors",
}

_MISC_ERRORS = {
    "Invalid IP version drops": "invalid_ip_version_drops",
    "Invalid IP header drops": "invalid_ip_header_drops",
    "Invalid IP proto field drops": "invalid_ip_proto_field_drops",
    "Invalid packet size drops": "invalid_packet_size_drops",
    "Invalid LISP control port drops": "invalid_lisp_control_port_drops",
    "Invalid LISP checksum drops": "invalid_lisp_checksum_drops",
    "Unsupported LISP packet type drops": "unsupported_lisp_packet_type_drops",
    "Unknown packet drops": "unknown_packet_drops",
}


_HEADER = (
    r"LISP (EID|RLOC|Miscellaneous) Statistics"
    r"(?: for instance ID (\d+)| for all EID instances)? - last cleared: (.+)"
)
_SECTION = (
    r"(Control Packets|Errors|Cache Related|Forwarding|"
    r"ITR Map-Resolvers|ETR Map-Servers):"
)
_WINDOWS = ("five_seconds", "one_minute", "five_minutes")
_RTT = "AvgRTT(5 sec/1 min/5 min)"
_FIELDS = {
    "EID": {
        "Control Packets": _EID_CONTROL,
        "Errors": _EID_ERRORS,
        "Cache Related": _CACHE,
        "Forwarding": _FORWARDING,
    },
    "RLOC": {"Control Packets": _RLOC_CONTROL, "Errors": _RLOC_ERRORS},
    "Miscellaneous": {"Errors": _MISC_ERRORS},
}


def _numbers(
    names: tuple[str, ...], values: tuple[str, ...], line: str
) -> dict[str, int]:
    return {
        key: value
        for key, cell in zip(names, values, strict=True)
        if (value := counter_value(cell, line)) is not None
    }


def _series(names: tuple[str, ...], value: str, line: str) -> dict[str, int]:
    # A blank RTT window still has its slash separator.
    cell = rf"({NUMBER}|)" if names == _WINDOWS else rf"({NUMBER})"
    pattern = r"\s*/\s*".join([cell] * len(names))
    if not (match := re.fullmatch(pattern, value)):
        raise ValueError(f"Invalid counter series: {line}")
    return _numbers(names, match.groups(), line)


def _value(label: str, value: str, line: str) -> object:
    if label.endswith(" in/out"):
        return _series(("inbound", "outbound"), value, line)
    if label.endswith("(5 sec/1 min/5 min)"):
        return _series(_WINDOWS, value, line)
    if label.endswith("on-queue/no-reply"):
        return _series(("on_queue", "no_reply"), value, line)
    if label.endswith("created/deleted"):
        return _series(("created", "deleted"), value, line)
    if label == "DDT ITR Map-Requests dropped":
        match = re.fullmatch(
            rf"({NUMBER}) \(nonce-collision: ({NUMBER}), bad-xTR-nonce: ({NUMBER})\)",
            value,
        )
        if not match:
            raise ValueError(f"Invalid DDT counters: {line}")
        return _numbers(
            ("dropped", "nonce_collision", "bad_xtr_nonce"), match.groups(), line
        )
    if label in {"Number of data signals processed", "Number of reachability reports"}:
        match = re.fullmatch(rf"({NUMBER}) \(\+ dropped ({NUMBER})\)", value)
        if not match:
            raise ValueError(f"Invalid forwarding counters: {line}")
        return _numbers(("count", "dropped"), match.groups(), line)
    if label in {"Cache full", "Time since last signal suppressed change"}:
        return value
    return counter_value(value, line)


def _counters(rows: list[str], labels: dict[str, str]) -> dict[str, object]:
    result: dict[str, object] = {}
    context = None
    for i, line in enumerate(rows):
        if line == "Publish-Subscribe in/out:" and labels is _EID_CONTROL:
            result["publish_subscribe"] = _counters(rows[i + 1 :], _PUBLISH_SUBSCRIBE)
            break
        if line in labels and line.startswith("NSF "):
            # These counters have no colon and a blank final column is trimmed.
            continue
        label, value = match_row(r"(.+?)(?::\s+|\s{2,})(.+)", line).groups()
        if label in {"Map-Register records in/out", "Map-Notify records in/out"}:
            context = label.split()[0]
        if label == "Authentication failures":
            label = f"{context} {label}"
        if label not in labels:
            raise ValueError(f"Unrecognized statistics row: {line}")
        if not is_placeholder(value):
            add(result, labels[label], _value(label, value, line), line)
    return result


def _resolvers(rows: list[str]) -> dict[str, Resolver]:
    header = heading(
        rows,
        f"Map-Resolver LastReply Metric ReqsSent Positive Negative No-Reply {_RTT}",
    )
    peers: dict[str, Resolver] = {}
    keys = ("metric", "requests_sent", "positive", "negative", "no_reply")
    for row in table_rows(
        rows,
        header,
        "LastReply",
        "Metric",
        "ReqsSent",
        "Positive",
        "Negative",
        "No-Reply",
        "AvgRTT",
    ):
        match = match_row(rf"({IP_ADDRESS})\s+" + rf"({CELL})\s+" * 6 + r"(.+)", row)
        address, last, *cells, rtt = match.groups()
        entry = cast(Resolver, _numbers(keys, tuple(cells), row))
        if not is_placeholder(last):
            entry["last_reply"] = last
        if rtt and not is_placeholder(rtt):
            entry["average_rtt"] = cast(Intervals, _series(_WINDOWS, rtt, row))
        add(peers, address, entry, row)
    return peers


def _servers(rows: list[str]) -> dict[str, Server]:
    heading(rows, f"Map-Server {_RTT}")
    peers: dict[str, Server] = {}
    pending = iter(enumerate(rows))
    for i, row in pending:
        if (
            re.fullmatch(IP_ADDRESS, row)
            and i + 1 < len(rows)
            and not re.match(rf"{IP_ADDRESS}(?:\s|$)", rows[i + 1])
        ):
            row += " " + next(pending)[1]
        address, rtt = match_row(rf"({IP_ADDRESS})(?:\s+(.+))?", row).groups()
        entry = Server()
        if rtt and not is_placeholder(rtt):
            entry["average_rtt"] = cast(Intervals, _series(_WINDOWS, rtt, row))
        add(peers, address, entry, row)
    return peers


def _group(name: str, cleared: str, rows: list[str]) -> dict[str, object]:
    fields: dict[str, object] = {}
    if not is_placeholder(cleared):
        fields["last_cleared"] = cleared
    for title, body in blocks(rows, _SECTION):
        label = title[1]
        key = label.lower().replace(" ", "_").replace("-", "_")
        if name == "EID" and label == "ITR Map-Resolvers":
            add(fields, key, _resolvers(body), title[0])
        elif name == "EID" and label == "ETR Map-Servers":
            add(fields, key, _servers(body), title[0])
        elif label in _FIELDS[name]:
            add(fields, key, _counters(body, _FIELDS[name][label]), title[0])
        else:
            raise ValueError(f"Unexpected {name} section: {title[0]}")
    return fields


def _statistics(rows: list[str], iid: str | None) -> tuple[str | None, Statistics]:
    data: dict[str, object] = {}
    for header, body in blocks(rows, _HEADER):
        name, instance, cleared = header.groups()
        if name == "EID":
            if iid is not None and instance != iid:
                raise ValueError(f"Invalid EID statistics header: {header[0]}")
            iid = instance
        elif instance:
            raise ValueError(f"Unexpected instance: {header[0]}")
        add(data, name.lower(), _group(name, cleared, body), header[0])
    if "eid" not in data:
        raise ValueError("Missing EID statistics")
    return iid, cast(Statistics, data)


@register(
    OS.CISCO_IOSXE,
    rf"show lisp service {SERVICE} statistics",
    doc_template="show lisp service <service> statistics",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp (?P<lisp_id>\d+|all) service {SERVICE} statistics",
    doc_template="show lisp <lisp-id> service <service> statistics",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp instance-id (?P<instance_id>\d+) ethernet statistics",
    doc_template="show lisp instance-id <instance-id> ethernet statistics",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp (?:locator-table (?P<locator_table>{NAME}) )?"
    r"instance-id (?P<instance_id>\d+|\*) (?P<service>ipv4|ipv6) statistics",
    doc_template="show lisp [locator-table <locator-table>] instance-id "
    "<instance-id> <service> statistics",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp (?P<lisp_id>\d+|all) (?P<instance_id>\d+|\*) "
    r"(?P<service>ipv4|ipv6) statistics",
    doc_template="show lisp <lisp-id> <instance-id> <service> statistics",
)
class ShowLispServiceStatisticsParser(
    BaseParser[
        ShowLispServiceStatisticsResult, "ShowLispServiceStatisticsResultWithNulls"
    ]
):
    """Parse LISP instance service statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispServiceStatisticsResult:
        """Group EID, RLOC, and miscellaneous statistics in each report."""
        result = ShowLispServiceStatisticsResult()
        for router, iid, rows in reports(output):
            report = (
                result
                if router is None
                else result.setdefault("routers", {}).setdefault(router, Router())
            )
            for header, body in blocks(rows, r"LISP EID Statistics .+"):
                instance, stats = _statistics([header[0], *body], iid)
                if instance is not None:
                    add(report.setdefault("instances", {}), instance, stats, header[0])
                elif "statistics" in report:
                    raise ValueError(f"Duplicate statistics: {header[0]}")
                else:
                    report["statistics"] = stats
        return result
