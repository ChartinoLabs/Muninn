"""Edge cases for IOS-XE LISP tables."""

import re
from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError, ParserNotFoundError
from muninn.parsers.iosxe.show_lisp_map_cache import ShowLispMapCacheParser

_ROOT = Path(__file__).parent / "iosxe"
_CACHE = _ROOT / "show_lisp_all_instance-id_101_ipv4_map-cache/001_sgt/input.txt"


def test_down_locator() -> None:
    """Keep state and encapsulation ID even without a weight."""
    output = _CACHE.read_text().replace("up          50/50        -", "down  50/-  21")
    result = ShowLispMapCacheParser.parse(output)
    cache = result["routers"]["0"]["101"]["address_families"]["IPv4"]["vrfs"]["red"]
    assert cache["mappings"]["192.168.9.0/24"]["locators"]["10.1.8.8"] == {
        "uptime": "00:04:02",
        "state": "down",
        "priority": 50,
        "encap_iid": "21",
    }


@pytest.mark.parametrize("row", ["unreadable locator", "10.1.8.8 00:04:02 up 50/50 -"])
def test_bad_or_duplicate_locator(row: str) -> None:
    """Reject unparsed data and duplicate locator addresses."""
    with pytest.raises(ParseError) as error:
        ShowLispMapCacheParser.parse(_CACHE.read_text() + "\n" + row)
    assert isinstance(error.value.__cause__, ValueError)
    assert row in str(error.value.__cause__)


def test_no_extranet(runtime: Muninn) -> None:
    """Recognize the complete missing-table reply, including the router banner."""
    output = (
        "================================================\n"
        "Output for router lisp 0\n"
        "================================================\n"
        "% Extranet table ext1 not found."
    )
    with pytest.raises(EmptyOutputError):
        cmd = "show lisp extranet ext1 instance-id 101"
        runtime.parse("ios-xe", cmd, f"R1#{cmd}\n{output}\nR1#")


def test_disabled_tables(runtime: Muninn) -> None:
    """Only an entirely disabled report has nothing to return."""
    command = "show lisp all instance-id * ethernet server rloc members"
    capture = _capture(_MEMBERS)
    banner = capture.split("LISP RLOC")[0].replace(
        "lisp 0\n", "lisp 0 instance-id 102\n"
    )
    disabled = banner.lstrip().split("\n", 1)[1] + "% EID table not enabled for MAC."
    with pytest.raises(EmptyOutputError):
        runtime.parse("ios-xe", command, f"R1#{command}\n{disabled}\nR1#")
    result = runtime.parse("ios-xe", command, capture + "\n" + disabled)
    assert result["routers"]["0"]["102"] == {"disabled_eid_table": "MAC"}


_MEMBERS = "show lisp all instance-id 101 ipv4 server rloc members"
_DETAIL = "show lisp all instance-id 101 ipv4 server detail internal"
_DYNAMIC = "show lisp all instance-id 101 dynamic-eid detail"
_SERVICE = "show lisp instance-id 4100 ipv4"
_FORWARD = "show ip lisp instance-id 4100 forwarding state"
_DATABASE = "show lisp instance-id 21 ipv4 database"


def _capture(command: str) -> str:
    return next((_ROOT / command.replace(" ", "_")).glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "printed", "field"),
    [
        ("show lisp", "    7", "eid_instance_count"),
        (
            "show lisp instance-id 16777214 dn statistics",
            "     2",
            "active_dn_etr_ems_registration_link_count",
        ),
        ("show lisp extranet ext1 instance-id 101", "entries: 5", "total_entries"),
        ("show lisp extranet summary", "4294967295", "max_allowed"),
        ("show lisp all instance-id 101 ipv6 smr", "Entries: 1", "entries"),
        (_SERVICE, "60 secs", "activity_check_period_seconds"),
        (_DYNAMIC, "discovered: 3", "roaming_dynamic_eids_discovered"),
        (_MEMBERS, "2 total", "total"),
        (_DATABASE, "no-route 0", "no_route"),
        (_DETAIL, "failures:   0", "authentication_failures"),
    ],
)
def test_optional_counter(
    runtime: Muninn, command: str, printed: str, field: str
) -> None:
    """An unavailable count must not become zero or discard the table."""
    original = _capture(command)
    edited = original.replace(printed, re.sub(r"\d+", "N/A", printed))

    def remove_count(entry: dict) -> None:
        entry.pop(field, None)
        for item in entry.values():
            if isinstance(item, dict):
                remove_count(item)

    expected = runtime.parse("ios-xe", command, original)
    actual = runtime.parse("ios-xe", command, edited)
    assert actual != expected
    remove_count(expected)
    assert actual == expected


def test_forwarding_tables(runtime: Muninn) -> None:
    """Keep the table heading with its instance and read MTU bounds independently."""
    raw = _capture(_FORWARD)
    second = re.sub(r"\bred\b", "blue", raw).replace("4100", "4200").replace("576", "-")
    second = re.sub(r".*SGT Policy Fwd.*", "", second)
    router = runtime.parse("ios-xe", _FORWARD, raw + "\n" + second)["routers"]["0"]
    assert router["4100"]["red"]["eid_table"] == "IPv4:red"
    state = router["4200"]["blue"]
    assert state["eid_table"] == "IPv4:blue"
    mtu = state["rloc_transport_vrfs"]["Default"]["address_families"]["IPv4"]
    assert (
        "path_mtu_discovery_min" not in mtu and mtu["path_mtu_discovery_max"] == 65535
    )


def test_capability_alignment(runtime: Muninn) -> None:
    """Reject an unrelated row among capability continuations."""
    raw = _capture("show lisp").replace("Domain-Info", "Domain-Info\ngarbage row")
    with pytest.raises(ParseError, match="garbage row"):
        runtime.parse("ios-xe", "show lisp", raw)


def test_sparse_members(runtime: Muninn) -> None:
    """An empty validity or origin column must stay empty."""
    raw = _capture(_MEMBERS).replace("Yes", "", 1)
    raw = raw.replace("Registration                 Yes", " " * 29 + "Idle")
    members = runtime.parse("ios-xe", _MEMBERS, raw)["routers"]["0"]["101"]["members"]
    assert members == {
        "10.16.2.2": {"origin": "Registration"},
        "10.1.8.8": {"valid": "Idle"},
    }


def test_sparse_site(runtime: Muninn) -> None:
    """Keep right-aligned counts in place after a wrap or blank cell."""
    command = "show lisp all instance-id 101 ipv4 server summary"
    name = "a-very-long-site-name-for-testing"
    raw = (
        _capture(command)
        .replace("xtr1_1", name + "\n")
        .replace(
            "xtr2                          1          1      0",
            "xtr2                          1                 0",
        )
    )
    raw = raw.replace("show lisp", "sh lisp").replace("\n", "\r\n") + "\r\nR1#"
    sites = runtime.parse("ios-xe", command, raw)["routers"]["0"]["address_families"][
        "IPv4"
    ]["sites"]
    assert sites[name] == {"configured": 1, "registered": 1, "inconsistent": 0}
    assert sites["xtr2"] == {"configured": 1, "inconsistent": 0}


def test_cache_wrap_and_vrfs() -> None:
    """A wrapped locator with an empty Encap-IID can recur in another VRF."""
    raw = _CACHE.read_text().replace("SGT: 4003", "SGT: --")
    second = (
        raw[raw.index("===") :]
        .replace("red", "blue")
        .replace("10.1.8.8 ", "10.1.8.8\n ")
        .replace("up          50/50        -", "probing 50/50")
    )
    result = ShowLispMapCacheParser.parse(raw + "\n" + second)
    vrfs = result["routers"]["0"]["101"]["address_families"]["IPv4"]["vrfs"]
    mapping = vrfs["blue"]["mappings"]["192.168.9.0/24"]
    assert "sgt" not in mapping and mapping["software_only"]
    assert mapping["locators"]["10.1.8.8"]["state"] == "probing"
    assert "encap_iid" not in mapping["locators"]["10.1.8.8"]
    assert "red" in vrfs


def test_independent_vrfs(runtime: Muninn) -> None:
    """Repeated addresses under different VRFs are distinct."""
    for cmd, original in [(_DATABASE, "sub1"), (_SERVICE, "red"), (_DYNAMIC, "blue")]:
        raw = _capture(cmd)
        second = raw[raw.index("---") :] if cmd == _DYNAMIC else raw
        result = runtime.parse(
            "ios-xe", cmd, raw + "\n" + re.sub(rf"\b{original}\b", "green", second)
        )
        router = result["routers"]["0"]
        if cmd == _DATABASE:
            vrfs = router["21"]["IPv4"]["vrfs"]
        elif cmd == _SERVICE:
            vrfs = router["4100"]["vrfs"]
        else:
            vrfs = router
        assert vrfs[original] == vrfs["green"]


def test_database_columns(runtime: Muninn) -> None:
    """Preserve a compound state and domain ID across empty columns."""
    command = _DATABASE + " 21.1.1.0/24"
    raw = _capture(command.replace("/", "_"))
    raw = (
        raw.replace("cfg-intf", " " * 8)
        .replace("Yes  1", "     1")
        .replace("Yes  4", "Idle")
    )
    db = runtime.parse("ios-xe", command, raw)["routers"]["0"]["21"]["IPv4"]["vrfs"][
        "sub1"
    ]
    mapping = db["mappings"]["21.1.1.0/24"]
    loc = mapping["locators"]["1.3.1.1"]
    assert "source" not in loc and loc["state"] == "site-self, reachable"
    servers = mapping["map_servers"]
    assert servers["1.2.1.1"] == {"uptime": "00:00:48", "domain_id": "1"}
    assert servers["4.2.1.1"] == {"uptime": "00:00:48", "ack": "Idle"}


def test_registration_without_scope(runtime: Muninn) -> None:
    """Keep a down locator when flags and scope are absent."""
    raw = (
        _capture(_DETAIL)
        .replace(", proxy-reply, map-notify", "")
        .replace("up          50/50   IPv4 none", "down 50/50")
    )
    sites = runtime.parse("ios-xe", _DETAIL, raw)["routers"]["0"]["sites"]
    mapping = sites["xtr2"]["allowed_eid_prefixes"]["101"]["192.168.9.0/24"]
    registration = mapping["registrations"]["10.1.8.8"]
    assert "flags" not in registration
    assert registration["locators"]["10.1.8.8"] == {
        "state": "down",
        "priority": 50,
        "weight": 50,
        "local": "yes",
    }


def test_wrapped_smr(runtime: Muninn) -> None:
    """A full-width IPv6 prefix can wrap before the producer."""
    command = "show lisp all instance-id 101 ipv6 smr"
    prefix = "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff/128"
    raw = _capture(command).replace("2001:192:168::/64", prefix + "\n")
    table = runtime.parse("ios-xe", command, raw)["routers"]["0"]["red"]["101"]
    assert table["prefixes"] == {prefix: "local EID"}
    with pytest.raises(ParseError, match="junk/64"):
        runtime.parse("ios-xe", command, raw + "\njunk/64 local EID")


def test_blank_locator_state(runtime: Muninn) -> None:
    """Do not shift the priority or scope into the empty state column."""
    raw = _capture(_DETAIL).replace("up          50/50", "            50/50")
    sites = runtime.parse("ios-xe", _DETAIL, raw)["routers"]["0"]["sites"]
    mapping = sites["xtr1_1"]["allowed_eid_prefixes"]["101"]["192.168.0.1/32"]
    etr = mapping["registrations"]["10.16.2.2"]
    locator = etr["locators"]["10.16.2.2"]
    assert "state" not in locator and locator["priority"] == 50


def test_blank_priority_weight() -> None:
    """A placeholder can occupy the entire priority and weight cell."""
    raw = _CACHE.read_text().replace("50/50        -", "-            17")
    result = ShowLispMapCacheParser.parse(raw)
    vrfs = result["routers"]["0"]["101"]["address_families"]["IPv4"]["vrfs"]
    locator = vrfs["red"]["mappings"]["192.168.9.0/24"]["locators"]["10.1.8.8"]
    assert locator == {"uptime": "00:04:02", "state": "up", "encap_iid": "17"}


def test_dn_router_scope(runtime: Muninn) -> None:
    """A second IID under one banner still belongs to that router."""
    command = "show lisp 0 instance-id 16777214 dn statistics"
    raw = _capture(command)
    second = raw[raw.index("LISP EID") :].replace("16777214", "4")
    result = runtime.parse("ios-xe", command, raw + "\n" + second)
    assert result["routers"]["0"]["4"] == result["routers"]["0"]["16777214"]


def test_extranet_instances(runtime: Muninn) -> None:
    """Preserve repeated policy and provider sections with new instance IDs."""
    command = "show lisp extranet ext1 instance-id 101"
    raw = _capture(command)
    second = raw.replace("ID: 101", "ID: 102")
    result = runtime.parse("ios-xe", command, raw + "\n" + second)
    assert set(result["home_instances"]) == {"101", "102"}
    command = "show lisp extranet summary"
    raw = _capture(command)
    provider = raw[
        raw.index("  Provider Instance") : raw.index("  Total Subscriber Instances")
    ]
    result = runtime.parse(
        "ios-xe",
        command,
        raw.replace(provider, provider + provider.replace("111", "222")),
    )
    assert set(result["extranets"]["ext1"]["provider_instances"]) == {"111", "222"}


def test_idle_map_server(runtime: Muninn) -> None:
    """Keep a server without a timestamp alongside a working peer."""
    raw = _capture(_SERVICE).replace(" (4d23h)", "", 1).replace("20 secs", "-- secs")
    raw = raw.replace("/0", "N/A", 1)
    result = runtime.parse("ios-xe", _SERVICE, raw)
    service = result["routers"]["0"]["4100"]["vrfs"]["red"]
    assert "multiple_smr_suppression_time_seconds" not in service
    assert service["locator_status_algorithms"]["minimum_mask_lengths"] == {
        "IPv6": "/0"
    }
    with pytest.raises(ParseError, match="Duplicate mask"):
        runtime.parse("ios-xe", _SERVICE, raw.replace("IPv6 RLOC", "IPv4 RLOC"))
    assert service["etr_map_servers"] == {
        "44.44.44.44": {},
        "100.100.100.100": {"last_map_reg_sent": "4d23h"},
    }


def test_service_registration(runtime: Muninn) -> None:
    """The instance service pattern must leave dynamic-eid to its own parser."""
    command = _SERVICE.replace("ipv4", "dynamic-eid")
    raw = f"R1#{command}\n{_capture(_SERVICE)}"
    with pytest.raises((ParseError, ParserNotFoundError)):
        runtime.parse("ios-xe", command, raw)
