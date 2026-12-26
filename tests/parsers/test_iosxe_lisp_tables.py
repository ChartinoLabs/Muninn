"""IOS-XE LISP tables edge cases using edited CLI captures."""

import re
from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError, ParserNotFoundError
from muninn.os import OS
from muninn.parsers.iosxe.show_lisp_map_cache import ShowLispMapCacheParser

_ROOT = Path(__file__).parent / "iosxe"


def _capture(command: str, number: str = "001") -> str:
    name = command.replace(" ", "_").replace("*", "all")
    directory = _ROOT / name.replace("/", "_")
    if not directory.exists():
        directory = _ROOT / name.replace("/", "-")
    return next(directory.glob(f"{number}_*/input.txt")).read_text()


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


@pytest.mark.parametrize(
    "suffix",
    [
        "instance-id 101 decapsulation filter",
        "instance-id 4100 dynamic-eid",
        "eid-table vlan 101 dynamic-eid summary",
        "instance-id 1031 ethernet map-cache reverse-address-resolution",
        "instance-id 101 ethernet publication",
        "instance-id 101 ethernet publication aabb.cc00.c901/48",
        "0 instance-id 101 ethernet publisher",
        "instance-id 101 ethernet server",
    ],
)
def test_unreadable_row(runtime: Muninn, suffix: str) -> None:
    """Reject an unreadable row even after a complete table."""
    command = f"show lisp {suffix}"
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("iosxe", command, _capture(command) + "\nbad row")


def test_duplicate_publication(runtime: Muninn) -> None:
    """A publisher may publish multiple prefixes but cannot repeat a row."""
    command = "show lisp instance-id 101 ethernet publication"
    output = _capture(command).rstrip()
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, output + "\n" + output.splitlines()[-1])


def test_publisher_state(runtime: Muninn) -> None:
    """Keep unfamiliar multiword states and omit placeholder session types."""
    command = "show lisp 0 instance-id 101 ethernet publisher"
    output = _capture(command).replace("Reachable", "Server unavailable")
    output = output.replace("Up               T", "Down             -")
    result = runtime.parse("iosxe", command, output)
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command + " address-resolution", output)
    publisher = result["publishers"]["100.100.100.100"]
    assert publisher["state"] == "Server unavailable"
    assert publisher["session"] == "Down"
    assert "type" not in publisher


def test_partial_locator(runtime: Muninn) -> None:
    """A down locator can have no probe history or weight."""
    suffix = "ethernet map-cache reverse-address-resolution"
    output = _capture(f"show lisp instance-id 1031 {suffix}")
    output = output.replace("admin-down", "down").replace("255/0         -", "255/N/A")
    command = f"sh lisp locator-table default instance-id 1031 {suffix}"
    output = f"R1# {command}\n{output}\nR1#".replace("\n", "\r\n")
    result = runtime.parse("iosxe", command, output)
    table = result["routers"]["0"]["1031"]["address_families"]["MAC"]
    locator = table["vlans"]["101"]["mappings"]["aabb.cc00.ca00/48"]["locators"][
        "192.168.3.3"
    ]
    assert locator == {"uptime": "00:00:07", "state": "down", "priority": 255}


def test_filter_scopes(runtime: Muninn) -> None:
    """Retain the same RLOC in two VRFs with different counts and origins."""
    command = "show lisp instance-id 101 decapsulation filter"
    red = _capture(command)
    blue = (
        red.replace("red", "blue")
        .replace("1 entries", "- entries")
        .replace("Config", "--")
    )
    tables = runtime.parse("iosxe", command, red + "\n" + blue)["instances"]["101"]
    assert tables["red"]["entries"] == 1
    assert tables["blue"]["source_rlocs"]["100:33:33::33"] == []
    assert "entries" not in tables["blue"]


def test_dynamic_detail(runtime: Muninn) -> None:
    """Separate repeated headings and omit empty interface and flag values."""
    command = "show lisp locator-table default instance-id 4100 dynamic-eid detail"
    red = _capture(command).split("\n", 1)[1]
    blue = (
        red.replace('"red"', '"blue"')
        .replace("Vlan101", "")
        .replace("do not register, no-roam", "-")
    )
    vrfs = runtime.parse("iosxe", command, red + "\n" + blue)["router_instances"]["0"][
        "4100"
    ]["vrfs"]
    assert set(vrfs) == {"red", "blue"}
    row = vrfs["blue"]["192_168_1_0"]["roaming_dynamic_eids"]["192.168.1.1"]
    assert "interface" not in row and "flags" not in row


def test_sparse_summary(runtime: Muninn) -> None:
    """A wrapped name or missing fields must not shift timers."""
    command = "show lisp locator-table default instance-id 4100 dynamic-eid summary"
    name = "long-dynamic-eid-name-wrapped"
    output = _capture(command).replace("192_168_1_0", name + "\n" + " " * 11)
    output = output.replace("Vl101", "     ").replace("never     0", "never")
    names = runtime.parse("iosxe", command, output)["routers"]["0"]["4100"]["vrfs"][
        "red"
    ]
    assert names[name]["192.168.1.1"] == {"uptime": "02:48:39", "last_packet": "never"}


def test_cache_placeholders(runtime: Muninn) -> None:
    """Preserve locator history when the cache has unavailable counters."""
    command = "show lisp instance-id 1031 ethernet map-cache aabb.cc00.ca00"
    output = (
        _capture(command)
        .replace("1 entries", "N/A entries")
        .replace("Vlan 101", "Vlan -")
    )
    output = output.replace("10/50", "N/A").replace("1ms", "--")
    output = output.replace("never/never", "never/N/A")
    result = runtime.parse(
        "iosxe",
        command.replace("show", "sh"),
        output + "\n" + output.replace("IID 1031", "IID 1032"),
    )
    assert set(result["routers"]["0"]) == {"1031", "1032"}
    cache = result["routers"]["0"]["1031"]["address_families"]["MAC"]
    assert "entries" not in cache and "vlan" not in cache
    row = cache["cache"]["mappings"]["aabb.cc00.ca00/48"]["locators"]["11.11.11.11"]
    assert row["last_rloc_probe_sent"] == "00:00:08"
    assert row["last_priority_change"] == "never" and "last_weight_change" not in row
    assert not {"priority", "weight", "rtt_ms"}.intersection(row)


def test_publication_columns(runtime: Muninn) -> None:
    """An Encap-IID can follow a blank locator or be absent."""
    command = "show lisp instance-id 101 ethernet publication"
    output = _capture(command).replace("total 2", "total -")
    output = output.replace("11.11.11.11     -", "                77").replace(
        "22.22.22.22     -", "22.22.22.22"
    )
    table = runtime.parse("iosxe", command, output)["publication"]
    assert "entries_total" not in table
    entries = table["prefixes"]
    assert entries["aabb.cc00.c901/48"]["publishers"]["100.100.100.100"] == {
        "last_published": "15:52:51",
        "encap_iid": "77",
    }
    assert (
        entries["aabb.cc00.d101/48"]["publishers"]["100.100.100.100"]["locator"]
        == "22.22.22.22"
    )


def test_publication_locator(runtime: Muninn) -> None:
    """A missing state must not consume the Encap-IID."""
    command = "show lisp instance-id 101 ethernet publication aabb.cc00.c901/48"
    output = _capture(command).replace("10/10   up        -", "--                77")
    publishers = runtime.parse("iosxe", command, output)["publication"]["prefixes"][
        "aabb.cc00.c901/48"
    ]["publishers"]
    assert publishers["100.100.100.100:4342"]["locators"]["11.11.11.11"] == {
        "encap_iid": "77"
    }


def test_publisher_blank_columns(runtime: Muninn) -> None:
    """A full-width publisher can have a blank type or trailing state."""
    command = "show lisp 0 instance-id 101 ethernet publisher"
    address = "2001:abcd:aaaa:bbbb:cccc:dddd:eeee:ffff"
    output = _capture(command).replace("100.100.100.100".ljust(40), address.ljust(40))
    output = output.replace(
        "T                Established", "                 Established"
    ).replace("L                Off", "L")
    publishers = runtime.parse("iosxe", command, output)["publishers"]
    assert publishers[address] == {
        "state": "Reachable",
        "session": "Up",
        "pubsub_state": "Established",
    }
    assert "pubsub_state" not in publishers["23.23.23.23"]


def test_site_boundaries(runtime: Muninn) -> None:
    """Distinguish continuations from new sites without registrants."""
    command = "show lisp instance-id 101 ethernet server"
    output = _capture(command).replace("Shire", "site-name-that-wraps\n     ")
    output = output.replace("yes#   11.11.11.11:65042", "yes*#  11.11.11.11:65042")
    extra = (
        output.splitlines()[-1]
        .replace(" " * 15, "New".ljust(15), 1)
        .replace("11.11.11.11:65042", " " * 17)
    )
    sites = runtime.parse("iosxe", command, output + "\n" + extra)["instances"]["101"][
        "sites"
    ]
    row = sites["New"]["aabb.cc00.c901/48"]
    assert "who_last_registered" not in row
    assert (
        row["up"] == "yes"
        and row["reliable_transport"]
        and row["locators_down_or_unreachable"]
    )
    assert "aabb.cc00.c901/48" in sites["site-name-that-wraps"]


def test_binding_instances(runtime: Muninn) -> None:
    """A host in two adjacent instance tables belongs to both."""
    command = "show lisp instance-id * ethernet server address-resolution"
    block = (
        _capture(command)
        .split("Address-resolution data for router lisp 0 instance-id 101")[1]
        .split("===")[0]
    )
    first = "Address-resolution data for router lisp 0 instance-id 101" + block
    result = runtime.parse(
        "iosxe", command, first + first.replace("instance-id 101", "instance-id 102")
    )
    assert set(result["routers"]["0"]) == {"101", "102"}
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("iosxe", command, first + "bad row")


def test_unset_map_server(runtime: Muninn) -> None:
    """Omit a two-word placeholder while retaining a subsequent server."""
    command = "show lisp instance-id 4100 dynamic-eid"
    output = _capture(command).replace(
        "Map-Server(s): 1.1.1.1", "Map-Server(s): not set"
    )
    table = runtime.parse("iosxe", command, output)["router_instances"]["0"]["4100"]
    assert table["vrfs"]["red"]["test"]["map_servers"] == {"2.2.2.2": {}}


def test_full_name_columns(runtime: Muninn) -> None:
    """Read names that reach the next column without a space."""
    command = "show lisp eid-table vlan 101 dynamic-eid summary"
    name = "Auto-L2-group-101-001"
    output = _capture(command).replace("Auto-L2-group-101    ", name)
    table = runtime.parse("iosxe", command, output)["routers"]["0"]["101"]
    assert "aabb.cc00.c901" in table["dynamic_eids"][name]
    command = "show lisp instance-id 101 ethernet server"
    output = _capture(command).replace("Shire          ", "Shire0123456789")
    assert (
        "Shire0123456789"
        in runtime.parse("iosxe", command, output)["instances"]["101"]["sites"]
    )


def test_wrapped_publisher(runtime: Muninn) -> None:
    """Read a wrapped address without consuming the next publisher."""
    command = "show lisp 0 instance-id 101 ethernet publisher"
    output = _capture(command).replace("44.44.44.44", "2001:db8::44\n" + " " * 11)
    publishers = runtime.parse("iosxe", command, output)["publishers"]
    assert publishers["2001:db8::44"]["session"] == "Up"
    with pytest.raises(ParseError, match="Incomplete"):
        runtime.parse("iosxe", command, output + "\n2001:db8::45")


def test_invalid_publisher_identifier(runtime: Muninn) -> None:
    """A word made of hex letters is not a publisher endpoint or EID."""
    command = "show lisp instance-id 101 ethernet publication aabb.cc00.c901/48"
    output = _capture(command).replace("44.44.44.44:4342", "bad")
    with pytest.raises(ParseError, match="Publisher bad"):
        runtime.parse("iosxe", command, output)
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command.replace("aabb.cc00.c901/48", "bad"), output)


def _report(case: str) -> str:
    return (
        Path(__file__).parent / "iosxe" / f"show_lisp_{case}" / "input.txt"
    ).read_text()


def test_new_locator_state_and_blank_metric() -> None:
    """Do not constrain status words or turn an empty metric into zero."""
    raw = _report("instance-id_111_ipv4_map-cache/001_metric")
    result = Muninn().parse(
        "ios-xe",
        "show lisp instance-id 111 ipv4 map-cache",
        raw.replace("admin-down", "unreachable"),
    )
    peers = result["routers"]["0"]["111"]["address_families"]["IPv4"]["vrfs"]["prov"][
        "mappings"
    ]["0.0.0.0/0"]["petrs"]
    assert peers["21.21.21.21"]["state"] == "unreachable"
    assert "metric" not in peers["21.21.21.21"]
    assert peers["24.24.24.24"]["metric"] == 0


@pytest.mark.parametrize("replacement", ["unreadable row", "duplicate"])
def test_bad_registration(replacement: str) -> None:
    """Never skip a broken row or overwrite a registration."""
    raw = _report("instance-id_4100_ipv4_server/001_mixed_registrations")
    if replacement == "duplicate":
        replacement = raw.splitlines()[-1]
    with pytest.raises(ParseError) as exc:
        Muninn().parse(
            "ios-xe", "show lisp instance-id 4100 ipv4 server", raw + "\n" + replacement
        )
    assert replacement.split()[-1] in str(exc.value)


@pytest.mark.parametrize("prompt", [False, True])
def test_missing_publisher(prompt: bool) -> None:
    """A standalone missing publisher reply is empty."""
    raw = _report(
        "instance-id_all_ipv4_publisher_203.203.203.203/001_missing_publishers"
    )
    reply = next(row for row in raw.splitlines() if row.startswith("% Publisher"))
    command = "show lisp instance-id 4100 ipv4 publisher 203.203.203.203"
    if prompt:
        reply = f"Switch#{command}\r\n{reply}\r\nSwitch#"
    with pytest.raises(EmptyOutputError):
        Muninn().parse("ios-xe", command, reply)


def test_empty_site_section() -> None:
    """An isolated registration heading has no entries to report."""
    raw = _report("instance-id_all_ipv4_server_config-propagation/001_empty_sections")
    with pytest.raises(EmptyOutputError):
        Muninn().parse(
            "ios-xe",
            "show lisp instance-id 7100 ipv4 server config-propagation",
            raw.strip().splitlines()[-1],
        )


def test_sparse_publisher() -> None:
    """A blank type or PubSub state must not consume a word of the state."""
    raw = _report("0_instance-id_4100_ipv4_publisher/001_sessions")
    raw = raw.replace("L                Off", "                 Off")
    raw = raw.replace("Established", "", 1)
    result = Muninn().parse(
        "ios-xe", "show lisp 0 instance-id 4100 ipv4 publisher", raw
    )
    publishers = result["publishers"]
    assert publishers["23.23.23.23"] == {
        "state": "ETR Map-Server not found",
        "session": "Down",
        "pubsub_state": "Off",
    }
    assert publishers["44.44.44.44"] == {
        "state": "Reachable",
        "session": "Up",
        "type": "L",
    }


def test_blank_publication_locator() -> None:
    """Keep the IID in its column when no locator or count is printed."""
    raw = _report("instance-id_4100_ipv4_publication/001_publishers")
    raw = raw.replace("total 2", "total --").replace(
        "11.11.11.11     -", "                21"
    )
    result = Muninn().parse(
        "ios-xe", "show lisp instance-id 4100 ipv4 publication", raw
    )
    table = result["routers"]["0"]["4100"]["vrfs"]["red"]
    assert "entries_total" not in table
    assert table["prefixes"]["192.168.1.71/32"]["publishers"]["100.100.100.100"] == {
        "last_published": "3d20h",
        "encap_iid": "21",
    }


def test_imported_route_columns() -> None:
    """Blank Cache/DB must not shift State into it."""
    raw = _report("instance-id_102_ipv4_route-import_map-cache/001_static")
    raw = raw.replace("limit 5000", "limit N/A").replace(
        "           installed", "campus                idle"
    )
    result = Muninn().parse(
        "ios-xe", "show lisp instance-id 102 ipv4 route-import map-cache", raw
    )
    table = result["instances"]["102"]["address_families"]["IPv4"]["blue"]
    assert "limit" not in table
    assert table["prefixes"]["50.1.1.0/24"] == {
        "uptime": "00:00:13",
        "source": "static",
        "rloc_set": "campus",
        "state": "idle",
    }


@pytest.mark.parametrize("name", ["Shire-Campus-12", "Long-Campus-Site-Name"])
def test_site_name_at_column_boundary(name: str) -> None:
    """Preserve filled and wrapped names across continuation rows."""
    raw = _report("instance-id_4100_ipv4_server/001_mixed_registrations")
    site = name if len(name) == 15 else name + "\n" + " " * 15
    raw = (
        raw.replace("Shire          ", site)
        .replace("--", "  ")
        .replace("yes#", "yes*#")
    )
    result = Muninn().parse("ios-xe", "show lisp instance-id 4100 ipv4 server", raw)
    rows = result["instances"]["4100"]["sites"][name]
    assert rows["192.168.1.0/24"] == {"last_register": "never", "up": "no"}
    assert rows["192.168.1.71/32"]["locators_down_or_unreachable"]
    assert rows["192.168.1.71/32"]["reliable_transport"]


def test_sparse_petr() -> None:
    """An empty Encap-IID must not claim the metric."""
    raw = _report("instance-id_111_ipv4_map-cache/001_metric")
    raw = raw.replace("255/50", "-/50").replace("-         0", "          0")
    result = Muninn().parse("ios-xe", "show lisp instance-id 111 ipv4 map-cache", raw)
    peers = result["routers"]["0"]["111"]["address_families"]["IPv4"]["vrfs"]["prov"][
        "mappings"
    ]["0.0.0.0/0"]["petrs"]
    assert "priority" not in peers["21.21.21.21"]
    assert peers["24.24.24.24"]["metric"] == 0
    assert "encap_iid" not in peers["24.24.24.24"]


def test_placeholder_counters() -> None:
    """Preserve bytes and change times beside unavailable counters."""
    raw = _report("instance-id_4100_ipv4_map-cache_194.168.1.72_32/001_counters")
    raw = (
        raw.replace("57553(", "N/A(")
        .replace("count: 1", "count: -")
        .replace("2ms", "--ms")
    )
    result = Muninn().parse(
        "ios-xe", "show lisp instance-id 4100 ipv4 map-cache 194.168.1.72/32", raw
    )
    entry = result["routers"]["0"]["4100"]["address_families"]["IPv4"]["vrfs"]["red"][
        "mappings"
    ]["194.168.1.72/32"]
    assert "packets_out" not in entry and entry["bytes_out"] == 5755300
    peer = entry["locators"]["22.22.22.22"]
    assert "up_down_state_change_count" not in peer and "rtt_ms" not in peer
    assert peer["last_up_down_state_change"] == "00:34:10"


def test_publication_placeholders() -> None:
    """Omit missing epochs, path lengths, and RDP cells."""
    raw = _report("instance-id_4100_ipv4_publication_192.168.1.0_24/001_merged")
    raw = (
        raw.replace("epoch 0", "epoch --")
        .replace("[-]", "")
        .replace("0       100.44", "-       100.44")
    )
    result = Muninn().parse(
        "ios-xe", "show lisp instance-id 4100 ipv4 publication 192.168.1.0/24", raw
    )
    entry = result["routers"]["0"]["4100"]["vrfs"]["red"]["prefixes"]["192.168.1.0/24"]
    assert "entry_epoch" not in entry["publishers"]["100.44.44.44:4342"]
    assert (
        "rdp_length" not in entry["merged_locators"]["100.154.154.154"]["100.44.44.44"]
    )


def test_publisher_epochs() -> None:
    """A down publisher may have unavailable epochs and weights."""
    raw = _report("instance-id_4099_ipv4_publisher_203.203.203.203/001_entries")
    raw = (
        raw.replace("Established", "Idle")
        .replace("epoch 0", "epoch -")
        .replace("Epoch: 0", "Epoch: --")
        .replace("255/10", "255/-")
    )
    result = Muninn().parse(
        "ios-xe", "show lisp instance-id 4099 ipv4 publisher 203.203.203.203", raw
    )
    table = result["instances"]["4099"]["vrfs"]["red"]["IPv4"]
    assert table["publisher_state"] == "Idle" and "publisher_epoch" not in table
    entry = table["prefixes"]["0.0.0.0/0"]
    assert "epoch" not in entry
    assert entry["locators"]["203.203.203.203"] == {"priority": 255, "state": "up"}


def test_sparse_server_locator() -> None:
    """Keep the two-word scope aligned with blank status and weight."""
    raw = _report("instance-id_4100_ipv4_server_192.168.1.0_24/001_merged")
    raw = (
        raw.replace("tag:    0", "tag:    -")
        .replace("yes    up", "yes      ")
        .replace("10/50", "10/--")
    )
    result = Muninn().parse(
        "ios-xe", "show lisp instance-id 4100 ipv4 server 192.168.1.0/24", raw
    )
    entry = result["sites"]["site1"]["requested_eid_prefixes"]["4100"]["192.168.1.0/24"]
    assert "routing_table_tag" not in entry
    assert entry["merged_locators"]["100.99.99.99"]["100.99.99.99:30343"] == {
        "local": "yes",
        "priority": 10,
        "scope_family": "IPv4",
    }


def test_garbage_after_missing_publisher() -> None:
    """Identify the unexpected row following a valid missing publisher reply."""
    raw = _report(
        "instance-id_all_ipv4_publisher_203.203.203.203/001_missing_publishers"
    )
    with pytest.raises(ParseError, match="broken row"):
        Muninn().parse(
            "ios-xe",
            "show lisp instance-id * ipv4 publisher 203.203.203.203",
            raw.replace("not found.", "not found.\nbroken row", 1),
        )


def test_short_publisher_state() -> None:
    """A shorter state in a compact row can shift all remaining cells."""
    raw = _report("instance-id_101_ipv4_publisher/001_type_legend")
    result = Muninn().parse(
        "ios-xe",
        "show lisp instance-id 101 ipv4 publisher",
        raw.replace("Unreachable", "Quiet"),
    )
    assert result["publishers"]["13.13.13.13"] == {
        "state": "Quiet",
        "session": "Down",
        "type": "L",
        "pubsub_state": "Off",
    }


def test_missing_locator_attributes() -> None:
    """Keep the second timer when the first one contains a slash."""
    raw = _report("instance-id_4100_ipv4_map-cache_50.1.0.0_16/001_affinity")
    raw = raw.replace("never/never", "N/A/never").replace("rtt 1ms", "rtt N/A")
    raw = raw.replace("Affinity-id: 211", "Affinity-id: --")
    result = Muninn().parse(
        "ios-xe", "show lisp instance-id 4100 ipv4 map-cache 50.1.0.0/16", raw
    )
    mapping = result["routers"]["0"]["4100"]["address_families"]["IPv4"]["vrfs"]["red"][
        "mappings"
    ]["50.1.0.0/16"]
    locator = mapping["locators"]["100.165.165.165"]
    assert locator["last_weight_change"] == "never"
    assert {"last_priority_change", "rtt_ms", "affinity_ids"}.isdisjoint(locator)


def test_missing_publish_instance() -> None:
    """Keep the publish mode when its instance ID is unavailable."""
    raw = _report("instance-id_21_ipv4_publication_21.2.1.0_24/001_extranet")
    result = Muninn().parse(
        "ios-xe",
        "show lisp instance-id 21 ipv4 publication 21.2.1.0/24",
        raw.replace("instance-id 11", "instance-id --"),
    )
    entry = result["routers"]["0"]["21"]["vrfs"]["sub1"]["prefixes"]["21.2.1.0/24"]
    peer = entry["publishers"]["1.2.1.1:4342"]
    assert (
        peer["publish_mode"] == "publish-extranet" and "publish_instance_id" not in peer
    )


@pytest.mark.parametrize(
    "suffix",
    [
        "instance-id 101 ipv4 database config-propagation",
        "instance-id 101 ipv4 server config-propagation",
        "instance-id 101 ipv6 publication config-propagation detail",
        "instance-id 101 ethernet subscription address-resolution",
        "instance-id 101 ethernet server subscription address-resolution",
        "instance-id 101 named-services server detail",
        "instance-id 101 ethernet server summary",
        "instance-id 101 dynamic-eid detail",
        "all instance-id 101 service ipv4 rloc members",
        "all instance-id 101 service ipv6 smr",
        "all instance-id * ipv6 publisher",
        "all instance-id * ipv4 publication config-propagation",
        "eid-table vrf ipv6 publisher 192.0.2.1",
        "0 extranet summary",
        "0 instance-id 101 ethernet server address-resolution registration-history",
    ],
)
def test_keyword_selectors(runtime: Muninn, suffix: str) -> None:
    """Check literals and patterns together, even when a literal takes precedence."""
    command = f"show lisp {suffix}"
    matches = [
        spec
        for spec in runtime.registry.list_command_specs()
        if spec.os == OS.CISCO_IOSXE
        and (
            spec.compiled_pattern.fullmatch(command)
            if spec.compiled_pattern
            else spec.match_text == command
        )
    ]
    assert len(matches) == 1
    if pattern := matches[0].compiled_pattern:
        match = pattern.fullmatch(command)
        assert match
        for key, value in match.groupdict().items():
            if key in {"prefix", "eid", "eid_prefix", "site_name", "service"}:
                assert value not in {
                    "address-resolution",
                    "config-propagation",
                    "summary",
                    "detail",
                }


@pytest.mark.parametrize(
    "suffix",
    [
        "instance-id 101 ipv4 database detail",
        "instance-id 101 named-services server config-propagation",
        "instance-id 101 named-services subscription address-resolution",
        "instance-id 101 named-services map-cache summary",
        "all instance-id 101 summary server summary",
        "site name detail",
        "site name *",
        "site bad",
        "session bad",
        "vrf default session capability bad",
        "service summary",
        "prefix-list config-propagation",
        "remote-locator-set name address-resolution",
    ],
)
def test_reserved_arguments(runtime: Muninn, suffix: str) -> None:
    """A selector without its required argument cannot stand in for a name."""
    with pytest.raises(ParserNotFoundError):
        runtime.registry.get_parser_candidates("iosxe", f"show lisp {suffix}")


def test_repeated_unscoped_publication(runtime: Muninn) -> None:
    """A second table without an identifier must not overwrite the first."""
    command = "show lisp instance-id 101 ethernet publication"
    output = _capture(command)
    with pytest.raises(ParseError, match="Duplicate publication"):
        runtime.parse("iosxe", command, output + "\n" + output)


def test_incomplete_router_cache() -> None:
    """A router banner alone must not vanish from the cache report."""
    output = _CACHE.read_text().split("LISP IPv4 Mapping Cache")[0]
    with pytest.raises(ParseError, match="Missing cache"):
        ShowLispMapCacheParser.parse(output)
