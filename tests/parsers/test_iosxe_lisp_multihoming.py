"""IOS-XE LISP multihoming edge cases using edited CLI captures."""

import re
from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError
from muninn.parser import run_parser
from muninn.parsers.iosxe.show_lisp_server import ShowLispServerParser

_ROOT = Path(__file__).parent / "iosxe"


def _capture(command: str, number: str = "001") -> str:
    name = command.replace(" ", "_").replace("*", "all")
    directory = _ROOT / name.replace("/", "_")
    if not directory.exists():
        directory = _ROOT / name.replace("/", "-")
    return next(directory.glob(f"{number}_*/input.txt")).read_text()


_SUBSCRIPTION = "show lisp instance-id 4 named-services subscription firewall"

_STATS = "show lisp instance-id 4100 ipv4 statistics"

_SERVICE_CACHE = "show lisp instance-id 8188 ethernet map-cache"

_SERVICE_SITE = "show lisp instance-id 4 named-services server"

_TABLE = "show lisp locator-table default instance-id 4 named-services"

_SUBSCRIBER = "show lisp 0 instance-id 4 named-services subscriber"

_DATABASE = "show lisp multihoming site-id * database"

_SUMMARY = "show lisp instance-id 101 ethernet server summary"

_PREFIXES = "show lisp 0 instance-id 4 named-services server subscription detail"

_SERVICE_PEERS = "show lisp instance-id 4100 ipv6 statistics"


@pytest.mark.parametrize(
    "command",
    [_SUBSCRIPTION, _STATS, _SERVICE_CACHE, "show lisp server registration-history"],
)
def test_unreadable_row(runtime: Muninn, command: str) -> None:
    """Report an unexpected data row even after valid rows."""
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("iosxe", command, _capture(command) + "\nbroken row")


def test_repeated_server(runtime: Muninn) -> None:
    """A second row for the same map-server must not replace the first."""
    capture = _capture(_SUBSCRIPTION).replace("100.55.55.55", "100.44.44.44")
    with pytest.raises(ParseError, match="Duplicate entry"):
        runtime.parse("iosxe", _SUBSCRIPTION, capture)


def test_down_locator(runtime: Muninn) -> None:
    """A down locator can have a missing priority and a zero weight."""
    capture = _capture(_SERVICE_CACHE).replace("up ", "down ").replace("10/10", "-/0")
    cache = runtime.parse("iosxe", _SERVICE_CACHE, capture)["instances"]["8188"][
        "address_families"
    ]["MAC"]["vlans"]["210"]
    locator = cache["mappings"]["0017.0100.0001/48"]["locators"]["1:1:1:10::"]
    assert locator == {"state": "down", "uptime": "18:20:24", "weight": 0}


def test_authentication_failures(runtime: Muninn) -> None:
    """Identically labeled register and notify counts have distinct meanings."""
    counts = iter(["7", "9"])
    capture = re.sub(
        r"Authentication failures: +0",
        lambda _: f"Authentication failures: {next(counts)}",
        _capture(_STATS),
    )
    instance = runtime.parse("iosxe", _STATS, capture)["instances"]["4100"]
    control = instance["eid"]["control_packets"]
    assert control["map_register_authentication_failures"] == 7
    assert control["map_notify_authentication_failures"] == 9


def test_invalid_map_server(runtime: Muninn) -> None:
    """A word made of hex digits is not a map-server address."""
    with pytest.raises(ParseError, match="bad data"):
        runtime.parse("iosxe", _SUBSCRIPTION, _capture(_SUBSCRIPTION) + "\nbad data")


def test_missing_locator_fields(runtime: Muninn) -> None:
    """Multiword placeholders leave the neighboring state and priority intact."""
    capture = _capture(_SERVICE_CACHE).replace("18:20:24  up", "not set  down")
    capture = capture.replace("10/10        -", "10/0        not set")
    cache = runtime.parse("iosxe", _SERVICE_CACHE, capture)["instances"]["8188"][
        "address_families"
    ]["MAC"]["vlans"]["210"]
    locator = cache["mappings"]["0017.0100.0001/48"]["locators"]["1:1:1:10::"]
    assert locator == {"state": "down", "priority": 10, "weight": 0}


def test_row_after_no_registrations(runtime: Muninn) -> None:
    """Identify the bad line following an explicitly empty registration list."""
    command = "show lisp instance-id 4 named-services server name site1"
    capture = _capture(command).replace(
        "No registrations.", "No registrations.\nbroken row"
    )
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("iosxe", command, capture)


@pytest.mark.parametrize(
    ("command", "cell"),
    [
        (_SUBSCRIBER, "-               3"),
        (_TABLE + " subscription", "remote-eid"),
        (_TABLE + " server subscription", "00:36:47    1"),
        (_SERVICE_SITE, "100.11.11.11:63979"),
        (_SERVICE_SITE + " name site1", "yes    up"),
        (_SUBSCRIPTION, "Subs-Acked"),
        (_SUMMARY, "2      0"),
        (_SERVICE_CACHE, "10/10        -"),
        ("show lisp instance-id 8198 ethernet map-cache", "1d20h     up, self"),
        ("show lisp instance-id 1 ipv4 server registration-history", "7.255.0.1"),
        (_DATABASE, "site-other, unknown"),
        (_SERVICE_PEERS, "0/ 0/ 0"),
    ],
)
def test_blank_column(runtime: Muninn, command: str, cell: str) -> None:
    """A blank cell leaves its neighbors in the same fields as a dash."""
    capture = _capture(command)
    token = cell.partition("  ")[0]
    blank = capture.replace(cell, cell.replace(token, " " * len(token)))
    dash = capture.replace(cell, cell.replace(token, "-".ljust(len(token))))
    assert blank != capture
    assert runtime.parse("iosxe", command, blank) == runtime.parse(
        "iosxe", command, dash
    )


@pytest.mark.parametrize(
    "name", ["long-site-12345", "long-site-123456789\n               "]
)
def test_site_continuation(runtime: Muninn, name: str) -> None:
    """Wrapped and full-width site names apply to subsequent registration rows."""
    capture = _capture(_SERVICE_SITE).replace("site1          ", name)
    capture = capture.replace("100.22.22.22:11323", "not set")
    sites = runtime.parse("iosxe", _SERVICE_SITE, capture)["instances"]["4"]["sites"]
    assert list(sites) == [name.strip()]
    assert sites[name.strip()]["internet"] == {
        "last_register": "00:05:52",
        "up": "yes",
        "reliable_transport": True,
    }


def test_unreadable_timers(runtime: Muninn) -> None:
    """Column count alone does not identify a subscription row."""
    command = _TABLE + " subscription"
    with pytest.raises(ParseError, match="this is garbage data"):
        runtime.parse("iosxe", command, _capture(command) + "\nthis is garbage data")


@pytest.mark.parametrize(
    ("command", "old", "new", "path"),
    [
        (_TABLE + " subscription", "IID 4", "IID 9", "routers 0"),
        (_TABLE + " server subscription", "IID 4", "IID 9", "routers 0"),
        (_PREFIXES, "IID 4", "IID 9", "routers 0"),
        (
            "show lisp eid-table vrf red ipv4 subscription detail",
            "vrf red",
            "vrf blue",
            "routers 0 0 vrfs",
        ),
        (
            _SERVICE_CACHE,
            "Vlan 210",
            "Vlan 9",
            "instances 8188 address_families MAC vlans",
        ),
        (_STATS, "ID 4100", "ID 9", "instances"),
        (_SUMMARY, "lisp 0", "lisp 9", "routers"),
        ("show lisp multihoming site-id 123", "top ID 0", "top ID 9", "top_ids"),
        (_DATABASE, "IID 16777214", "IID 9", "routers 0"),
    ],
)
def test_repeated_reports(
    runtime: Muninn, command: str, old: str, new: str, path: str
) -> None:
    """The same data in a second context survives, but duplicate keys fail."""
    capture = _capture(command, "003" if command == _DATABASE else "001")
    body = re.sub(r"^.*(?:sh|show) lisp .*\n|\n\w+#\s*$", "", capture)
    data = runtime.parse("iosxe", command, body + "\n" + body.replace(old, new))
    for key in path.split():
        data = data[key]
    assert data[old.split()[-1]] == data[new.split()[-1]]
    with pytest.raises(ParseError, match="Duplicate entry"):
        runtime.parse("iosxe", command, body + "\n" + body)


def test_sparse_database(runtime: Muninn) -> None:
    """One missing database count leaves the next counter intact."""
    capture = _capture(_DATABASE, "003").replace("no-route 0", "no-route not set")
    db = runtime.parse("iosxe", _DATABASE, capture)["routers"]["0"]["16777214"]
    assert "no_route" not in db and db["inactive"] == 0


def test_missing_interface(runtime: Muninn) -> None:
    """A type may be printed without an attached interface."""
    command = "show lisp multihoming site-id 123"
    capture = _capture(command).replace("Gi1/0/1", "-")
    site = runtime.parse("iosxe", command, capture)["top_ids"]["0"]["123"]
    assert site["interface_type"] == "Ethernet" and "interfaces" not in site


def test_missing_flags(runtime: Muninn) -> None:
    """Keep a cache mapping without flags or encapsulation IID."""
    capture = (
        _capture(_SERVICE_CACHE)
        .replace(", complete, local-to-site", "")
        .replace("10/10        -", "10/10")
    )
    table = runtime.parse("iosxe", _SERVICE_CACHE, capture)["instances"]["8188"][
        "address_families"
    ]["MAC"]["vlans"]["210"]
    prefix = table["mappings"]["0017.0100.0001/48"]
    assert "state" not in prefix and prefix["locators"]["1:1:1:10::"]["weight"] == 10


@pytest.mark.parametrize(
    ("command", "total"),
    [
        (_SERVICE_CACHE, "1 entries"),
        (_PREFIXES, "1 entries"),
        (_SUBSCRIBER, "Entries total 3"),
        (_SUBSCRIPTION, "1 entries"),
    ],
)
def test_missing_total(runtime: Muninn, command: str, total: str) -> None:
    """Only the unavailable count is omitted."""
    capture = _capture(command)
    expected = runtime.parse("iosxe", command, capture)
    if command == _SERVICE_CACHE:
        del expected["instances"]["8188"]["address_families"]["MAC"]["vlans"]["210"][
            "entries"
        ]
    elif command == _SUBSCRIBER:
        del expected["entries_total"]
    else:
        table = expected["routers"]["0"]["4"]
        del table.get("subscriptions", table)["entries"]
    assert (
        runtime.parse(
            "iosxe", command, capture.replace(total, re.sub(r"\d", "-", total))
        )
        == expected
    )


def test_partial_drop_counts(runtime: Muninn) -> None:
    """Multiword placeholders in a counter group leave other counts intact."""
    capture = _capture(_STATS).replace("nonce-collision: 0", "nonce-collision: not set")
    capture = capture.replace("(+ dropped 0)", "(+ dropped not set)")
    eid = runtime.parse("iosxe", _STATS, capture)["instances"]["4100"]["eid"]
    assert eid["forwarding"]["reachability_reports"] == {"count": 0}
    assert eid["errors"]["ddt_itr_map_requests_dropped"] == {
        "dropped": 0,
        "bad_xtr_nonce": 0,
    }


def test_wrapped_registration(runtime: Muninn) -> None:
    """Both the prefix and the registered service may wrap."""
    command = _TABLE + " server subscription"
    name = "branch-network-inspection-service-primary-01"
    capture = _capture(command).replace("firewall", name + "\n")
    table = runtime.parse("iosxe", command, capture)["routers"]["0"]["4"]
    assert table["prefixes"][name]["registration"] == name


@pytest.mark.parametrize(
    ("source", "command"),
    [
        (_STATS, "show lisp 0 instance-id 4100 ipv4 statistics"),
        (_STATS, "show lisp instance-id 4100 arbitrary statistics"),
        (_SERVICE_SITE + " name site1", _TABLE + " server firewall"),
        (_PREFIXES, "show lisp eid-table default ipv4 server subscription detail"),
    ],
)
def test_unsupported_commands(runtime: Muninn, source: str, command: str) -> None:
    """Shared patterns must stay within the supported command forms."""
    body = re.sub(r"^.*show lisp .*\n", "", _capture(source))
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command, f"edge#{command}\n{body}")


@pytest.mark.parametrize("command", [_SERVICE_CACHE, _SUMMARY])
def test_wildcard_alias(runtime: Muninn, command: str) -> None:
    """The wildcard and specific forms share a parser and result."""
    wildcard = command.replace("lisp ", "lisp all ")
    capture = "Output for router lisp 0\n" + _capture(command)
    assert runtime.parse("iosxe", command, capture) == runtime.parse(
        "iosxe", wildcard, capture
    )


def test_missing_mappings(runtime: Muninn) -> None:
    """A positive count alone cannot stand in for a mapping."""
    header = _capture(_SERVICE_CACHE).splitlines()[0]
    with pytest.raises(ParseError, match="Missing MAC cache entries"):
        runtime.parse("iosxe", _SERVICE_CACHE, header)


_SITE = "multihoming site-id "


def _lisp_capture(command: str, case: str = "001") -> str:
    directory = _ROOT / ("show_lisp_" + command.replace(" ", "_"))
    return next(directory.glob(f"{case}_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "token"),
    [
        (_SITE + "600 database", "10/50"),
        (_SITE + "100 detail", "254/50"),
        (_SITE + "600 instance-id 1101", "10 / 50"),
        (_SITE + "123 instance-id 4100 server detail", "32787.aa.bb.cc"),
        (_SITE + "600 statistics", "0/4/4"),
        ("platform", "2000"),
        ("platform smr known-locators", "MS 3::3"),
        ("platform statistics", "35669/35669"),
        ("prefix-list site2list", "Import Publication"),
    ],
)
def test_invalid_data_row(command: str, token: str) -> None:
    """An unreadable row within a recognized block fails the whole parse."""
    output = _lisp_capture(command)
    assert token in output
    line = next(line for line in output.splitlines() if token in line)
    with pytest.raises(ParseError):
        Muninn.parse(
            "iosxe", "show lisp " + command, output.replace(line, "broken row", 1)
        )


def test_duplicate_registration() -> None:
    """Report the conflicting row even if its site name was elided."""
    output = _lisp_capture(_SITE + "100 server")
    last = output.splitlines()[-1]
    with pytest.raises(ValueError, match="L2-xTRs-00064"):
        run_parser(ShowLispServerParser, output + "\n" + last)


def test_down_registration() -> None:
    """Keep a new status and omit missing endpoint and time columns."""
    command = _SITE + "100 server"
    output = (
        _lisp_capture(command).replace("yes#", "down*").replace("192.0.2.11:22191", "-")
    )
    result = Muninn.parse(
        "iosxe", "show lisp " + command, output.replace("00:00:13", "not set")
    )
    assert list(result["instances"]["16777214"]["sites"]) == ["site1"]
    assert result["instances"]["16777214"]["sites"]["site1"]["L2-xTRs-00064"] == {
        "up": "down",
        "locators_down_or_unreachable": True,
    }


@pytest.mark.parametrize(
    ("command", "token", "replacement"),
    [
        (_SITE + "100 server", "192.0.2.11:22191", "bad-endpoint"),
        (_SITE + "100 server", "192.0.2.11:22191", "192.0.2.11.22191"),
        (_SITE + "100 detail", "100.11.11.11", "999.11.11.11"),
        (_SITE + "100 server L2-xTRs-00064", "[-]", "[-] [-]"),
        ("platform smr known-locators", "2::2", "bad:bad"),
        ("platform smr known-locators", "32 bits", "N/A\nIPv6: 12 bits"),
        ("prefix-list site2list", "2001:1820:1680:2000::/64", "junk/64"),
        ("0 prefix-list", "IID 101", "IID malformed"),
        ("platform", "OK", "OK\nIPv4 RLOC, local: -"),
    ],
)
def test_invalid_column(command: str, token: str, replacement: str) -> None:
    """Reject bad identifiers and duplicate labels with placeholder values."""
    output = _lisp_capture(command).replace(token, replacement, 1)
    with pytest.raises(ParseError):
        Muninn.parse("iosxe", "show lisp " + command, output)


def test_missing_locator_set() -> None:
    """Keep the discovery flag when the locator set name is absent."""
    command = _SITE + "600 database"
    output = _lisp_capture(command).replace("l2mh-loc-set-600", "-")
    result = Muninn.parse("iosxe", "show lisp " + command, output)
    mapping = result["sites"]["600"]["prefixes"]["L2-xTRs-00258"]
    assert "locator_set" not in mapping
    assert mapping["auto_discover_rlocs"] is True


def test_partial_counter() -> None:
    """A placeholder in the middle of a triple keeps later counters aligned."""
    command = _SITE + "600 statistics"
    output = _lisp_capture(command).replace("0/4/4", "0/N/A/4")
    result = Muninn.parse("iosxe", "show lisp " + command, output)
    counters = result["sites"]["600"]["eid"]["xtr"]
    assert "local_mac_eids_created" not in counters
    assert counters["local_mac_eids_deleted"] == 4


def test_sparse_locator_table() -> None:
    """A compound state must not shift left into a blank Source column."""
    command = _SITE + "600 database"
    output = _lisp_capture(command).replace(", auto-discover-rlocs", "")
    output = output.replace("cfg-intf", " " * 8).replace("site-other, unknown", "")
    result = Muninn.parse("iosxe", "show lisp " + command, output)
    mapping = result["sites"]["600"]["prefixes"]["L2-xTRs-00258"]
    assert "auto_discover_rlocs" not in mapping
    peers = mapping["locators"]
    assert "source" not in peers["100.11.11.11"]
    assert peers["100.11.11.11"]["state"] == "site-self, reachable"
    assert "state" not in peers["100.22.22.22"]


def test_wrapped_and_compact_locators() -> None:
    """Retain a wrapped address and a full row with just one field separator."""
    command = _SITE + "600 database"
    output = _lisp_capture(command).replace("100.11.11.11", "2001:db8:1234:5678::11\n")
    output = output.replace("auto-disc  site-other", "auto-disc site-other")
    result = Muninn.parse("iosxe", "show lisp " + command, output)
    peers = result["sites"]["600"]["prefixes"]["L2-xTRs-00258"]["locators"]
    assert peers["2001:db8:1234:5678::11"]["source"] == "cfg-intf"
    assert peers["100.22.22.22"]["state"] == "site-other, unknown"


def test_map_server_columns() -> None:
    """Keep ACK and domain ID independent on partial map-server rows."""
    command = _SITE + "100 database L2-xTRs-00064"
    output = (
        _lisp_capture(command).replace("Yes  0", "     0", 1).replace("Yes  0", "Yes")
    )
    result = Muninn.parse("iosxe", "show lisp " + command, output)
    servers = result["sites"]["100"]["prefixes"]["L2-xTRs-00064"]["map_servers"]
    assert servers["2001:100:88:88::88"] == {"uptime": "07:02:42", "domain_id": 0}
    assert servers["2001:100:99:99::99"] == {"uptime": "03:03:26", "ack": "Yes"}


def test_site_settings_across_top_ids() -> None:
    """Keep the same site separate under two top IDs and read wrapped DF lists."""
    command = "show lisp multihoming site-id * detail"
    body = _lisp_capture(_SITE + "123 detail").split("\n", 1)[1]
    second = body.replace("top ID 0", "top ID 1").replace("Gi1/0/1", "not set")
    second = second.replace("4100", "4100,\n            4102,-")
    tops = Muninn.parse("iosxe", command, body + "\n" + second)["lisp_instances"]
    assert tops["0"]["123"]["interface"] == "GigabitEthernet1/0/1"
    assert "interface" not in tops["1"]["123"]
    assert tops["1"]["123"]["df_status"]["active"] == ["4100", "4102"]


def test_blank_root_site() -> None:
    """Keep root cost aligned when a peer has a short reachability state."""
    command = _SITE + "600 instance-id 1101"
    output = _lisp_capture(command).replace("reachable", "draining")
    output = output.replace("600         200", "            200")
    result = Muninn.parse("iosxe", "show lisp " + command, output)
    peer = result["lisp_instances"]["0"]["600"]["1101"]["peers"]["100.22.22.22"]
    assert "root_site" not in peer
    assert peer["root_cost"] == 200


def test_instance_peer_without_root() -> None:
    """A down peer may have no spanning tree information."""
    command = _SITE + "600 instance-id 1101"
    output = _lisp_capture(command).replace("none        0", "none")
    output = output.replace(
        "reachable           32869.AABB.CC00.6F00  600         200", "idle"
    )
    result = Muninn.parse("iosxe", "show lisp " + command, output)
    peers = result["lisp_instances"]["0"]["600"]["1101"]["peers"]
    assert "root_cost" not in peers["100.11.11.11"]
    assert peers["100.22.22.22"] == {
        "priority": 10,
        "weight": 50,
        "reachability": "idle",
    }


@pytest.mark.parametrize("name", ["my-15-char-site", "a-long-site-name\n" + " " * 15])
def test_long_site_name(name: str) -> None:
    """Read full and wrapped site names even with a missing endpoint."""
    command = _SITE + "100 server"
    output = _lisp_capture(command).replace("site1          ", name)
    output = output.replace("* = Some locators are down or unreachable", "")
    output = output.replace("192.0.2.11:22191", " " * 16)
    sites = Muninn.parse("iosxe", "show lisp " + command, output)["instances"][
        "16777214"
    ]["sites"]
    entries = sites[name.strip()]
    assert len(entries) == 3
    assert entries["L2-xTRs-00064"] == {
        "last_register": "00:00:13",
        "up": "yes",
        "reliable_transport": True,
    }


def test_sparse_forwarding_locator() -> None:
    """Keep forwarding preferences aligned with missing local, scope, and RDP values."""
    command = _SITE + "100 server L2-xTRs-00064"
    output = _lisp_capture(command).replace("yes    up", "       idle", 1)
    output = output.replace("IPv6 none   [-]", "IPv6        -", 1).replace("[-]", "")
    sites = Muninn.parse("iosxe", "show lisp " + command, output)["sites"]
    reg = sites["site_uci"]["requested_eid_prefixes"]["16777214"]["L2-xTRs-00064"]
    locator = "2001:100:11:11::11"
    entry = reg["registrations"][locator + ".34630"]["locators"][locator]
    assert entry == {
        "state": "idle",
        "priority": 10,
        "weight": 10,
        "scope_family": "IPv6",
    }


def test_blank_root_id() -> None:
    """An absent root ID leaves the locator and state intact."""
    command = _SITE + "123 instance-id 4100 server detail"
    output = _lisp_capture(command).replace("32787.aa.bb.cc", " " * 14)
    sites = Muninn.parse("iosxe", "show lisp " + command, output)["sites"]
    reg = sites["site1"]["requested_eid_prefixes"]["16777214"]["L2-ROOT-123-4100"]
    locators = reg["registrations"]["100.11.11.11:39252"]["locators"]
    assert locators["100.11.11.11"] == {"state": "reachable"}


def test_partial_smr_report() -> None:
    """Omit missing mask and source values and retain wrapped sources."""
    command = "platform smr known-locators"
    output = _lisp_capture(command, "002").replace("32 bits", "- bits")
    output = output.replace("MS 100:44:44::44, MS 100:55:55::55", "", 1)
    output = output.replace(", MS", ",\n       MS")
    result = Muninn.parse("iosxe", "show lisp " + command, output)
    assert "masked_smr_bits" not in result
    locators = result["vrfs"]["default"]
    assert "known_from" not in locators["100:11:11::11"]
    assert locators["100:22:22::22"]["known_from"]["MS"] == [
        "100:44:44::44",
        "100:55:55::55",
    ]


def test_unitless_utilization() -> None:
    """Do not infer a percentage without a printed percent sign."""
    output = _lisp_capture("platform", "002").replace("10%", "10")
    with pytest.raises(ParseError):
        Muninn.parse("iosxe", "show lisp platform", output)


def test_repeated_fib_total() -> None:
    """Reject a repeated total after a notification type."""
    output = _lisp_capture("platform statistics").splitlines()
    output.insert(2, output[0])
    with pytest.raises(ParseError):
        Muninn.parse("iosxe", "show lisp platform statistics", "\n".join(output))


def test_prefix_list_routers() -> None:
    """Distinguish an unknown count from zero across router headings."""
    output = _lisp_capture("0 prefix-list")
    second = output.replace("router lisp 0", "router lisp 1").replace(
        "entries: 0", "entries: -"
    )
    routers = Muninn.parse("iosxe", "show lisp 0 prefix-list", output + "\n" + second)[
        "routers"
    ]
    assert routers["0"]["multisite"]["entries"] == {}
    assert set(routers["1"]["multisite"]) == {"instances"}


def test_prefix_sources() -> None:
    """Drop placeholders within the list of sources."""
    output = _lisp_capture("prefix-list site2list").replace("static,", "-,")
    routers = Muninn.parse("iosxe", "show lisp prefix-list site2list", output)[
        "routers"
    ]
    entry = routers["0"]["site2list"]["entries"]["2001:1820:1680:2000::/64"]
    assert entry["sources"] == ["publication"]


@pytest.mark.parametrize("pair", ["   / 50", "10 /   ", "-"])
def test_partial_peer_preference(runtime: Muninn, pair: str) -> None:
    """Preserve the other preference and the following root columns."""
    command = "show lisp multihoming site-id 600 instance-id 1101"
    capture = _capture(command)
    expected = pair.replace("   /", "- /").replace("/   ", "/ -")
    if pair == "-":
        expected = "- / -"
    assert runtime.parse(
        "iosxe", command, capture.replace("10 / 50", pair)
    ) == runtime.parse("iosxe", command, capture.replace("10 / 50", expected))


def test_partial_rtt_window(runtime: Muninn) -> None:
    """Keep resolver and server windows separate when the last RTT is blank."""
    capture = _capture(_SERVICE_PEERS)
    assert runtime.parse(
        "iosxe", _SERVICE_PEERS, capture.replace("0/ 0/ 0", "5/ 8/  ")
    ) == runtime.parse("iosxe", _SERVICE_PEERS, capture.replace("0/ 0/ 0", "5/ 8/ -"))


def test_blank_nsf_count(runtime: Muninn) -> None:
    """A blank NSF count is omitted like a dash."""
    capture = _capture(_SERVICE_PEERS)
    field = "NSF CEF replay entry count                        0"
    assert runtime.parse(
        "iosxe", _SERVICE_PEERS, capture.replace(field, field[:-1])
    ) == runtime.parse(
        "iosxe", _SERVICE_PEERS, capture.replace(field, field[:-1] + "-")
    )


def test_wrapped_statistics_peer(runtime: Muninn) -> None:
    """Read a wrapped map-server address followed by its three RTT windows."""
    capture = _capture(_SERVICE_PEERS)
    address = "2001:db8:1234:1234:1234:1234::1"
    output = capture.replace("44:44:44:44::", address)
    assert runtime.parse(
        "iosxe", _SERVICE_PEERS, output.replace(address, address + "\n")
    ) == runtime.parse("iosxe", _SERVICE_PEERS, output)


@pytest.mark.parametrize("cell", ["reachable", "32869.AABB.CC00.6F00"])
def test_preference_before_blank(runtime: Muninn, cell: str) -> None:
    """A blank after Pri/Wgt must not move the weight into Reachability."""
    command = "show lisp multihoming site-id 600 instance-id 1101"
    capture = _capture(command)
    assert runtime.parse(
        "iosxe", command, capture.replace(cell, " " * len(cell))
    ) == runtime.parse("iosxe", command, capture.replace(cell, "-"))
