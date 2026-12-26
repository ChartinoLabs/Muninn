"""IOS-XE LISP registrations edge cases using edited CLI captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_ROOT = Path(__file__).parent / "iosxe"


def _capture(command: str, number: str = "001") -> str:
    name = command.replace(" ", "_").replace("*", "all")
    directory = _ROOT / name.replace("/", "_")
    if not directory.exists():
        directory = _ROOT / name.replace("/", "-")
    return next(directory.glob(f"{number}_*/input.txt")).read_text()


_ETH_SITE = "show lisp instance-id 101 ethernet server detail"

_SERVER = "show lisp instance-id 4100 ethernet server subscription"

_REVERSE = "show lisp instance-id 1031 ethernet server reverse-address-resolution"

_AWAY = "show lisp instance-id 4100 ipv4 away"

_DB = "show lisp instance-id 5000 ipv4 database config-propagation 88.88.0.0/16"

_FWD = "show lisp instance-id 101 ipv4 forwarding eid remote"

_ETH_PEERS = "show lisp 0 instance-id 101 ethernet subscriber"

_CLIENT = "show lisp instance-id 1023 ethernet subscription"

_DETAIL = "show lisp instance-id 4100 ethernet subscription address-resolution detail"

_LOOKUP = _REVERSE.replace("lisp ", "lisp 0 ") + " aabb.cc00.ca00"


@pytest.mark.parametrize("command", [_ETH_SITE, _SERVER, _REVERSE, _LOOKUP])
def test_bad_row(runtime: Muninn, command: str) -> None:
    """A malformed row cannot disappear from an otherwise valid table."""
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("iosxe", command, _capture(command) + "\nunreadable row")


def test_duplicate_prefix(runtime: Muninn) -> None:
    """A second registration for the same key cannot overwrite the first."""
    output = _capture(_SERVER).rstrip()
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", _SERVER, output + "\n" + output.splitlines()[-1])


def test_down_locator(runtime: Muninn) -> None:
    """Keep a down locator and omit its unreported weight."""
    output = _capture(_ETH_SITE).replace("up ", "down ").replace("10/10", "10/-")
    result = runtime.parse("iosxe", _ETH_SITE.replace("detail", "name Shire"), output)
    prefix = result["sites"]["Shire"]["allowed_eid_prefixes"]["101"]["any-mac"]
    locator = prefix["registrations"]["11.11.11.11:33079"]["locators"]["11.11.11.11"]
    assert locator["state"] == "down"
    assert locator["priority"] == 10
    assert "weight" not in locator


def test_multiple_subscribers(runtime: Muninn) -> None:
    """A subscriber can appear without an index or xTR-ID."""
    command = _SERVER + " address-resolution detail"
    output = _capture(command)
    peer = next(line for line in output.splitlines() if "Subscriber 100." in line)
    output = output.replace(peer, peer.replace("45646", "45647") + "\n" + peer)
    lookup = (
        "show lisp eid-table vlan 101 ethernet server subscription address-resolution"
    )
    result = runtime.parse("iosxe", lookup + " 192.168.1.3/32", output)
    prefixes = result["routers"]["0"]["4100"]["prefixes"]
    subscribers = prefixes["192.168.1.3/32"]["subscribers"]
    assert subscribers["100.11.11.11:45647"] == {}
    assert subscribers["100.11.11.11:45646"]["subscriber_index"] == 5


@pytest.mark.parametrize(
    "command",
    [_SERVER, _SERVER + " address-resolution detail", _CLIENT, _DETAIL, _REVERSE],
)
def test_second_instance(runtime: Muninn, command: str) -> None:
    """A repeated prefix or endpoint belongs to its own printed IID."""
    body = _capture(command)
    if body.startswith(("show ", "msmr11#", "xtr11#")):
        body = body.split("\n", 1)[1]
    iid = command.split("instance-id ")[1].split()[0]
    output = body.rstrip() + "\n" + body.replace(iid, "9999")
    tables = runtime.parse("iosxe", command, output)["routers"]["0"]
    assert tables[iid] == tables["9999"]
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, body.rstrip() + "\n" + body)


def test_away_vrfs(runtime: Muninn) -> None:
    """Keep a shared prefix in two VRFs, even with a missing count."""
    body = _capture(_AWAY).rstrip()
    other = body.replace("default", "blue").replace("Entries: 1", "Entries: -")
    tables = runtime.parse("iosxe", _AWAY, body + "\n" + other)["routers"]["0"]["4100"]
    assert tables["blue"] == {"prefixes": tables["default"]["prefixes"]}


@pytest.mark.parametrize(
    ("command", "token"),
    [
        (_ETH_SITE, "up"),
        (_DB, "cfg-intf"),
        (_DB, "Yes"),
        (_SERVER, "never"),
        (_CLIENT, "00:13:06"),
        (_DETAIL, "Subs Acked"),
        (_FWD, "0x00000000"),
        (_AWAY, "00:00:25"),
    ],
)
def test_blank_column(runtime: Muninn, command: str, token: str) -> None:
    """A blank keeps adjacent values in the same columns as an explicit dash."""
    body = _capture(command)
    blank = body.replace(token, " " * len(token))
    marked = body.replace(token, "-".ljust(len(token)))
    assert runtime.parse("iosxe", command, blank) == runtime.parse(
        "iosxe", command, marked
    )


def test_missing_totals_and_wrapped_peer(runtime: Muninn) -> None:
    """Keep wrapped and untyped subscribers without deriving a count."""
    peer = "2001:db8:1234:5678:1234:5678:1234:5678.54087"
    body = _capture(_ETH_PEERS).replace("total 1", "total N/A")
    body = body.replace("66.66.66.66:54087", peer + "\n")
    body = body.rstrip().removesuffix("IID")
    assert runtime.parse("iosxe", _ETH_PEERS, body) == {
        "subscribers": {peer: {"type": "IID"}, "77.77.77.77:54123": {}}
    }


def test_subscription_placeholders(runtime: Muninn) -> None:
    """Neither count is required when the CLI leaves it blank."""
    body = (
        _capture(_SERVER).replace("1 entries", "-- entries").rstrip().removesuffix("2")
    )
    table = runtime.parse("iosxe", _SERVER, body)["routers"]["0"]["4100"]
    assert "entries" not in table
    assert "subscribers" not in table["prefixes"]["aacc.ccaa.cc00/48"]


def test_counter_separator(runtime: Muninn) -> None:
    """The slash within N/A does not separate the packet and byte counts."""
    body = _capture(_FWD).replace("0/0\n192", "3/N/A\n192")
    entry = runtime.parse("iosxe", _FWD, body)["prefixes"]["0.0.0.0/0"]
    assert entry["packets"] == 3
    assert "bytes" not in entry


@pytest.mark.parametrize("command", [_REVERSE, _REVERSE + " aabb.cc00.c900"])
def test_wrapped_hosts(runtime: Muninn, command: str) -> None:
    """Only real addresses in a continuation list should survive."""
    body = _capture(command)
    without_ipv4 = body.replace("192.168.3.2", "N/A")
    result = runtime.parse("iosxe", command, without_ipv4)
    assert "N/A" not in str(result)
    assert "2001:192:168:3::2" in str(result)
    for invalid in ("bad-host", "2001:192:168:3::2"):
        with pytest.raises(ParseError, match=invalid):
            runtime.parse("iosxe", command, body.replace("192.168.3.2", invalid))


def test_vrf_selector(runtime: Muninn) -> None:
    """The explicit locator VRF form applies to an address lookup."""
    command = (
        "show lisp instance-id 101 ethernet server address-resolution 192.168.1.72"
    )
    selector = command.replace("lisp ", "lisp locator-table vrf blue ")
    output = _capture(command)
    assert runtime.parse("iosxe", selector, output) == runtime.parse(
        "iosxe", command, output
    )
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", selector.replace("192.168.1.72", "detail"), output)


def test_full_width_subscriber(runtime: Muninn) -> None:
    """A peer that fills its column can touch the type."""
    peer = "2001:db8:1:2:3:4:5:6.12345"
    body = _capture(_ETH_PEERS).replace("66.66.66.66:54087         ", peer)
    assert (
        runtime.parse("iosxe", _ETH_PEERS, body)["subscribers"][peer]["type"] == "IID"
    )


@pytest.mark.parametrize(
    ("command", "field"),
    [
        ("show lisp instance-id 7000 ipv4 database config-propagation", "10/50"),
        (_SERVER + " address-resolution", "00:00:07"),
        (_CLIENT + " address-resolution", "00:13:06"),
    ],
)
def test_shifted_columns(runtime: Muninn, command: str, field: str) -> None:
    """Keep sparse rows aligned even under a wider subscription header."""
    body = _capture(command)
    if command.endswith("address-resolution"):
        heading = next(line for line in body.splitlines() if line.startswith("Prefix "))
        label = "Registration" if "Registration" in heading else "Created"
        body = body.replace(heading, heading.replace(label, "        " + label))
    expected = runtime.parse("iosxe", command, body.replace(field, "-"))
    assert (
        runtime.parse("iosxe", command, body.replace(field, " " * len(field)))
        == expected
    )


_IPV6 = "show lisp instance-id 4100 ipv6 "

_SERVICES = "show lisp instance-id 4 named-services "


@pytest.mark.parametrize(
    ("command", "token"),
    [
        (_IPV6 + "server extranet-policy", "2001:194:168:1::/64"),
        (_IPV6 + "server detail", "10/10"),
        (_IPV6 + "server subscription", "2001:194:168:1::72/128"),
        (_IPV6 + "smr", "2001:192:168:1::1/128"),
        (_IPV6 + "subscriber", "66.66.66.66:54087"),
        (_IPV6 + "subscription", "2001:194:168:1::72/128"),
        (_SERVICES + "map-cache firewall", "state change count: 2"),
        (_SERVICES + "publication firewall", "publisher epoch 0"),
        (_SERVICES + "publisher", "100.55.55.55"),
    ],
)
def test_invalid_row(runtime: Muninn, command: str, token: str) -> None:
    """Identify a malformed row even when the rest of the table is valid."""
    output = _capture(command).replace(token, "unreadable", 1)
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse("iosxe", command, output)


def test_duplicate_subscriber(runtime: Muninn) -> None:
    """Retain distinct ports but reject identical subscriber endpoints."""
    command = _IPV6 + "subscriber"
    output = _capture(command).replace("77.77.77.77", "66.66.66.66")
    result = runtime.parse(
        "iosxe", "show lisp eid-table vlan 4100 ipv6 subscriber", output
    )
    assert len(result["subscribers"]) == 2
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, output.replace("54123", "54087"))


def test_down_registration(runtime: Muninn) -> None:
    """An EID can report a new state without registration errors or ETRs."""
    output = _capture(_IPV6 + "server detail").split("Registration errors:")[0]
    result = runtime.parse(
        "iosxe", _IPV6 + "server name Shire", output.replace("complete", "down")
    )
    prefixes = result["sites"]["Shire"]["allowed_eid_prefixes"]["4100"]
    entry = prefixes["2001:192:168:1::71/128"]
    assert entry["state"] == "down"
    assert "registrations" not in entry and "registration_errors" not in entry


def test_probe_and_counter_placeholders(runtime: Muninn) -> None:
    """An unavailable count leaves the probe timer and other counters intact."""
    command = _SERVICES + "map-cache firewall"
    output = _capture(command).replace("count: 2", "count: not set")
    result = runtime.parse("iosxe", command, output.replace("  up ", "  down "))
    mapping = result["routers"]["0"]["4"]["address_families"]["DN"]["cache"][
        "mappings"
    ]["firewall"]
    locator = mapping["locators"]["100.11.11.11"]
    assert locator["state"] == "down"
    assert "up_down_state_change_count" not in locator
    assert locator["route_reachability_change_count"] == 1
    assert locator["last_rloc_probe_sent"] == "never"


def test_registration_columns(runtime: Muninn) -> None:
    """Keep a wrapped site, sparse fields, and both printed registration markers."""
    command = "show lisp instance-id 5000 ipv6 server config-propagation"
    name = "long-site-name-east"
    output = _capture(command).replace("site1", name + "\n     ")
    output = output.replace("never", "     ").replace("yes#", "yes*#")
    sites = runtime.parse("iosxe", command, output)["instances"]["5000"]["sites"]
    assert sites[name]["::/0"] == {"up": "no"}
    row = sites[name]["2001:51:51:1::/64"]
    assert row["up"] == "yes"
    assert row["reliable_transport"] and row["locators_down_or_unreachable"]


def test_sparse_publisher(runtime: Muninn) -> None:
    """Keep PubSub state separate from Type when either column is blank."""
    command = "show lisp 0 instance-id 4 named-services publisher"
    output = _capture(command).replace(" LI ", "    ").replace("Idle", "")
    output = "\n".join(line for line in output.splitlines() if " = " not in line)
    rows = runtime.parse("iosxe", command, output)["publishers"]
    assert rows["100.44.44.44"] == {
        "state": "Reachable",
        "session": "Down",
        "type": "L",
    }
    assert rows["100.55.55.55"] == {
        "state": "Reachable",
        "session": "Up",
        "pubsub_state": "Established",
    }


def test_repeated_subscription_table(runtime: Muninn) -> None:
    """Keep the same prefix in two VRFs even with an unavailable count and timer."""
    command = _IPV6 + "subscription"
    output = _capture(command).removeprefix(command)
    second = output.replace("red ", "blue ").replace("1 entries", "N/A entries")
    second = second.replace("00:13:06", " " * 8)
    result = runtime.parse("iosxe", command, output + "\n" + second)
    tables = result["routers"]["0"]
    assert tables["4100"]["vrfs"]["red"]["entries"] == 1
    table = tables["4100"]["vrfs"]["blue"]
    assert "entries" not in table
    row = table["prefixes"]["2001:194:168:1::72/128"]
    assert "created" not in row and row["last_update"] == "00:01:41"


@pytest.mark.parametrize("separator", ["", "\n" + " " * 40])
def test_long_subscription_prefix(runtime: Muninn, separator: str) -> None:
    """An overflowing prefix must not absorb the adjacent registration."""
    command = _IPV6 + "server subscription"
    prefix = "2001:194:168:1::72/128"
    long = "2001:0194:0168:0001:0000:0000:0000:0072/128"
    output = _capture(command).replace(prefix.ljust(40), long + separator, 1)
    output = output.rstrip().removesuffix("2")
    result = runtime.parse("iosxe", command, output)
    row = result["routers"]["0"]["4100"]["prefixes"][long]
    assert row["registration"] == prefix and "subscribers" not in row


@pytest.mark.parametrize("command", [_IPV6 + "smr", _IPV6 + "server detail"])
def test_repeated_instances(runtime: Muninn, command: str) -> None:
    """Keep distinct IIDs under the same router and reject a repeated IID."""
    block = "Output for router lisp 0 instance-id 4100\n" + _capture(command)
    second = block.replace("4100", "4101")
    router = runtime.parse("iosxe", command, block + "\n" + second)["routers"]["0"]
    if command.endswith("server detail"):
        tables = {
            iid: item["sites"]["Shire"]["allowed_eid_prefixes"][iid]
            for iid, item in router["instances"].items()
        }
    else:
        tables = router["red"] if command.endswith("smr") else router
    assert tables["4100"] == tables["4101"]
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, block + "\n" + block)


@pytest.mark.parametrize("suffix", ["map-cache firewall", "publication firewall"])
def test_service_instances(runtime: Muninn, suffix: str) -> None:
    """Read both instances with missing locator columns."""
    command = _SERVICES + suffix
    block = _capture(command).removeprefix(
        "pxtr11#sh lisp in 4 named-services publication firewall"
    )
    block = block.replace("10/50", "N/A  ").replace("[-]", "").replace(" -\n", "  \n")
    result = runtime.parse(
        "iosxe", command, block + "\n" + block.replace("IID 4", "IID 5")
    )
    tables = result["routers"]["0"]
    if suffix.startswith("map-cache"):
        tables = {
            iid: item["address_families"]["DN"]["cache"]["mappings"]
            for iid, item in tables.items()
        }
    assert tables["4"] == tables["5"]


def test_optional_subscriber_type(runtime: Muninn) -> None:
    """Preserve a peer even when the count and the type are absent."""
    command = _IPV6 + "subscriber"
    output = _capture(command).replace("Entries total 1", "").replace("IID", "", 1)
    table = runtime.parse("iosxe", command, output)
    assert "entries_total" not in table
    assert table["subscribers"]["66.66.66.66:54087"] == {}


@pytest.mark.parametrize("word", ["unreadable", "unreadable" * 4])
def test_unreadable_publication(runtime: Muninn, word: str) -> None:
    """A stray word cannot stand for an entire publication row."""
    command = "show lisp locator-table default instance-id 4 named-services publication"
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse("iosxe", command, _capture(command) + "\n" + word)


def test_probe_rtt_placeholder(runtime: Muninn) -> None:
    """An unreported RTT leaves the probe time intact."""
    command = "show lisp 0 instance-id 4 named-services map-cache firewall"
    result = runtime.parse("iosxe", command, _capture(command).replace("2ms", "N/A"))
    mapping = result["routers"]["0"]["4"]["address_families"]["DN"]["cache"][
        "mappings"
    ]["firewall"]
    locator = mapping["locators"]["100.22.22.22"]
    assert locator["last_rloc_probe_sent"] == "00:13:58"
    assert "rtt_ms" not in locator


@pytest.mark.parametrize(
    ("command", "notice"),
    [
        ("show lisp all instance-id * ipv6 subscriber", "not enabled for MAC."),
        (
            "show lisp instance-id * named-services map-cache firewall",
            "not found in cache.",
        ),
    ],
)
def test_garbage_after_notice(runtime: Muninn, command: str, notice: str) -> None:
    """Report the unreadable line after a valid wildcard reply."""
    output = _capture(command.replace("*", "star")).replace(
        notice, notice + "\nunreadable", 1
    )
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse("iosxe", command, output)


def _instance_capture(suffix: str, case: str, iid: str = "4100") -> str:
    directory = f"show_lisp_instance-id_{iid}_" + suffix.replace(" ", "_")
    return (_ROOT / directory / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("suffix", "case"),
    [
        ("ipv4 server subscription", "001_registrations"),
        ("ipv4 subscriber", "002_affinity"),
        ("ipv6 publisher", "002_no_type"),
        ("ipv6 map-cache", "001_locators"),
        ("ipv6 forwarding eid remote", "001_counters"),
        ("ipv6 publication detail", "002_merged"),
        ("ipv6 server", "001_registrations"),
    ],
)
def test_unreadable_row(runtime: Muninn, suffix: str, case: str) -> None:
    """Report a broken row even after valid entries."""
    text = _instance_capture(suffix, case) + "\nunreadable row"
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("iosxe", f"show lisp instance-id 4100 {suffix}", text)


def test_duplicate_merged_source(runtime: Muninn) -> None:
    """A repeated locator is valid only for a different source address."""
    text = _instance_capture("ipv6 publication detail", "002_merged")
    text += "\n" + text.rstrip().splitlines()[-1]
    with pytest.raises(ParseError, match="Duplicate entry.*100.99.99.99"):
        runtime.parse(
            "iosxe", "show lisp 0 instance-id 4100 ipv6 publication detail", text
        )


def test_down_publisher(runtime: Muninn) -> None:
    """A down publisher can omit its locator table."""
    text = _instance_capture("ipv6 publication detail", "001_prefixes")
    text = text.split("Locator ")[0].replace("entry-state complete", "entry-state down")
    data = runtime.parse(
        "iosxe",
        "show lisp 0 eid-table vrf red ipv6 publication 2001:192:168:1::71/128",
        text,
    )
    entry = data["routers"]["0"]["4100"]["vrfs"]["red"]["prefixes"][
        "2001:192:168:1::71/128"
    ]
    peer = entry["publishers"]["100.100.100.100:4342"]
    assert peer["entry_state"] == "down"
    assert "locators" not in peer


def test_subscription_count_placeholder(runtime: Muninn) -> None:
    """A missing subscriber count leaves the other fields intact."""
    text = _instance_capture("ipv4 server subscription", "001_registrations")
    text = text.rstrip()[:-1] + "N/A"
    data = runtime.parse(
        "iosxe", "show lisp eid-table red ipv4 server subscription", text
    )
    entry = data["routers"]["0"]["4100"]["prefixes"]["182.168.0.0/16"]
    assert entry["last_update"] == "never"
    assert "subscribers" not in entry


@pytest.mark.parametrize("blank", ["Down", "L", "Off"])
def test_sparse_publisher_instance(runtime: Muninn, blank: str) -> None:
    """A blank cell must not consume a word from the state."""
    text = _instance_capture("ipv6 publisher", "001_type")
    text = (
        text.replace(" " + blank + " ", " " * (len(blank) + 2), 1)
        if blank != "Off"
        else text.replace("Off", "")
    )
    data = runtime.parse("iosxe", "show lisp instance-id 4100 ipv6 publisher", text)
    fields = {
        "state": "ETR Map-Server not found",
        "session": "Down",
        "type": "L",
        "pubsub_state": "Off",
    }
    assert data["publishers"]["23.23.23.23"] == {
        k: v for k, v in fields.items() if v != blank
    }


def test_wrapped_site(runtime: Muninn) -> None:
    """A long site name and a missing peer leave the IID and flags intact."""
    text = _instance_capture("ipv6 server", "001_registrations")
    text = (
        text.replace("Shire", "South-Campus-Building-A\n     ")
        .replace("--", "  ")
        .replace("yes#", "new*#")
    )
    data = runtime.parse("iosxe", "show lisp instance-id 4100 ipv6 server", text)
    site = data["instances"]["4100"]["sites"]["South-Campus-Building-A"]
    assert site["2001:192:168:1::/64"] == {"last_register": "never", "up": "no"}
    assert site["2001:192:168:1::71/128"]["locators_down_or_unreachable"]


def test_sparse_locator_before_map_servers(runtime: Muninn) -> None:
    """Use locator offsets until the map server heading."""
    text = _instance_capture("ipv6 database config-propagation", "001_servers", "5000")
    text = text.replace("auto-disc ", " " * 10).replace("no-route 0", "no-route N/A")
    data = runtime.parse(
        "iosxe", "show lisp instance-id 5000 ipv6 database config-propagation", text
    )
    table = data["routers"]["0"]["5000"]["IPv6"]["vrfs"]["internet"]
    assert "no_route" not in table
    peer = table["mappings"]["2001:88:88:1::/64"]["locators"]["100.99.99.99"]
    assert "source" not in peer
    assert peer["state"] == "site-other, report-reachable"


def test_import_tables(runtime: Muninn) -> None:
    """The same prefix can appear in two EID tables."""
    text = _instance_capture("ipv6 route-import map-cache", "001_static", "4099")
    body = text.split("\n", 1)[1]
    text += "\n" + body.replace("vrf red", "vrf blue").replace("limit 5000", "limit --")
    data = runtime.parse(
        "iosxe", "show lisp instance-id 4099 ipv6 route-import map-cache", text
    )
    tables = data["instances"]["4099"]["address_families"]["IPv6"]
    assert tables["red"]["prefixes"] == tables["blue"]["prefixes"]
    assert "limit" not in tables["blue"]


def test_repeated_headers(runtime: Muninn) -> None:
    """Independent instance headers do not need an intervening banner."""
    text = _instance_capture("ipv4 smr", "001_producers")
    text += "\n" + text.replace("4100", "4101").replace("Entries: 3", "Entries: --")
    data = runtime.parse("iosxe", "show lisp instance-id * ipv4 smr", text)
    instances = data["routers"]["0"]
    assert instances["red"]["4100"]["prefixes"] == instances["red"]["4101"]["prefixes"]
    assert "entries" not in instances["red"]["4101"]


def test_optional_probe_rtt(runtime: Muninn) -> None:
    """A probe can lack an RTT and a weight can be unavailable."""
    text = _instance_capture("ipv6 map-cache prefix", "001_probe")
    text = text.replace("00:34:10 (rtt 2ms)", "never").replace("10/10", "10/N/A")
    data = runtime.parse(
        "iosxe",
        "show lisp instance-id 4100 ipv6 map-cache 2001:194:168:1::72/128",
        text,
    )
    table = data["routers"]["0"]["4100"]["address_families"]["IPv6"]["vrfs"]["red"]
    locator = table["mappings"]["2001:194:168:1::72/128"]["locators"]["22.22.22.22"]
    assert locator["last_rloc_probe_sent"] == "never"
    assert locator["priority"] == 10
    assert "weight" not in locator and "rtt_ms" not in locator


def test_missing_packet_bytes(runtime: Muninn) -> None:
    """The slash in N/A is part of the bytes placeholder."""
    text = _instance_capture("ipv6 forwarding eid remote", "001_counters").replace(
        "0/0", "7/N/A"
    )
    data = runtime.parse(
        "iosxe", "show lisp instance-id 4100 ipv6 forwarding eid remote", text
    )
    assert data["prefixes"]["::/0"]["packets"] == 7
    assert "bytes" not in data["prefixes"]["::/0"]


def test_empty_cache(runtime: Muninn) -> None:
    """An explicit zero needs no prefix block."""
    text = _instance_capture("ipv6 map-cache", "001_locators").splitlines()[0]
    data = runtime.parse(
        "iosxe",
        "show lisp instance-id 4100 ipv6 map-cache",
        text.replace("1 entries", "0 entries"),
    )
    assert data["routers"]["0"]["4100"]["address_families"]["IPv6"]["vrfs"]["red"] == {
        "entries": 0,
        "iid": "4100",
        "mappings": {},
    }


@pytest.mark.parametrize("bad", ["===", "bad.bad  IID"])
def test_invalid_subscriber(runtime: Muninn, bad: str) -> None:
    """Reject stray dividers and malformed addresses."""
    text = _instance_capture("ipv4 subscriber", "001_endpoints")
    with pytest.raises(ParseError, match=bad.split()[0]):
        runtime.parse(
            "iosxe", "show lisp instance-id 4100 ipv4 subscriber", text + "\n" + bad
        )


def test_repeated_probe_heading(runtime: Muninn) -> None:
    """The second probing heading is malformed even with no fields."""
    text = _instance_capture("ipv6 map-cache prefix", "001_probe")
    heading = "RLOC-probing loc-status algorithm:"
    with pytest.raises(ParseError, match=heading):
        runtime.parse(
            "iosxe",
            "show lisp instance-id 4100 ipv6 map-cache 2001:194:168:1::72/128",
            text.replace(heading, heading + "\n" + heading),
        )


def test_publication_alias_echo(runtime: Muninn) -> None:
    """Strip the abbreviated echo and keep the same publication details."""
    text = _instance_capture("ipv6 publication prefix", "001_wrapped")
    cmd = (
        "show lis locator-table default instance-id 4100 "
        "ipv6 publication 2001:192:168:1::71/128"
    )
    expected = runtime.parse("iosxe", cmd.replace("lis ", "lisp "), text)
    assert runtime.parse("iosxe", cmd, f"R1#{cmd}\r\n{text}\r\nR1#") == expected


@pytest.mark.parametrize(
    "cmd",
    [
        "show lispp eid-table red ipv6 publication 2001:db8::/64",
        "show lisp eid-table vrf red ipv6 publication 2001:db8::/64",
        "show lisp all instance-id 4100 ipv6 publisher",
        "show lisp instance-id 4100 ipv6 publisher |",
    ],
)
def test_unsupported_selectors(runtime: Muninn, cmd: str) -> None:
    """An unsupported spelling or selector should not claim a parser."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", cmd, _instance_capture("ipv6 publisher", "001_type"))


@pytest.mark.parametrize("suffix", ["ipv4 subscriber", "ipv6 route-import map-cache"])
def test_bad_row_after_notice(runtime: Muninn, suffix: str) -> None:
    """Report the bad line after a valid disabled-table notice."""
    directory = "show_lisp_all_instance-id_all_" + suffix.replace(" ", "_")
    text = next((_ROOT / directory).glob("*/input.txt")).read_text()
    text = text.split("not enabled for")[0] + "not enabled for IPv6.\nbad row"
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("iosxe", f"show lisp all instance-id * {suffix}", text)


@pytest.mark.parametrize("field", ["never", "2 "])
def test_ipv6_subscription_timers(runtime: Muninn, field: str) -> None:
    """A late Created column must not move into Last Update."""
    command = _IPV6 + "server subscription"
    output = _capture(command)
    head, _, tail = output.rpartition(field)
    assert runtime.parse(
        "iosxe", command, head + " " * len(field) + tail
    ) == runtime.parse("iosxe", command, head + "-" + tail)


def test_affinity_list_without_type(runtime: Muninn) -> None:
    """The first affinity ID stays in the list when Type is blank."""
    command = "show lisp instance-id 4100 ipv4 subscriber"
    output = _capture(command, "002").replace("IID", "   ")
    data = runtime.parse("iosxe", command, output)
    assert data["subscribers"]["10.10.10.10:19199"] == {"affinity_ids": [200, 10]}


def test_missing_subscriber_instance(runtime: Muninn) -> None:
    """An incomplete banner cannot turn a scoped table into a standalone reply."""
    command = "show lisp all instance-id * ipv4 subscriber"
    output = _capture(command).replace("lisp 0 instance-id 4101", "lisp 0", 1)
    with pytest.raises(ParseError, match="instance ID"):
        runtime.parse("iosxe", command, output)


@pytest.mark.parametrize(
    "command",
    [
        "show lisp instance-id * ethernet server address-resolution",
        "show lisp 0 instance-id 1031 ethernet server reverse-address-resolution",
        "show lisp 0 instance-id 1031 ethernet server reverse-address-resolution"
        " detail",
    ],
)
def test_missing_resolution_section(runtime: Muninn, command: str) -> None:
    """An empty banner should identify the incomplete section."""
    output = _capture(command).replace("% EID table not enabled for MAC.", "", 1)
    with pytest.raises(ParseError, match="ValueError.*[Aa]ddress-resolution"):
        runtime.parse("iosxe", command, output)


def test_truncated_resolution_detail(runtime: Muninn) -> None:
    """Do not index the first binding when only the heading remains."""
    command = "show lisp 0 instance-id 101 ethernet server address-resolution detail"
    output = _capture(command).split("Site name:")[0]
    with pytest.raises(ParseError, match="Missing bindings"):
        runtime.parse("iosxe", command, output)


@pytest.mark.parametrize("field", ["yes", "up"])
def test_touching_etr_rdp_labels(runtime: Muninn, field: str) -> None:
    """Keep the registering ETR and RDP separate when an earlier cell is blank."""
    command = "show lisp instance-id 21 ipv4 server name multisite"
    output = _capture(command)
    before, after = output.split("Merged locators")
    assert runtime.parse(
        "iosxe",
        command,
        before + "Merged locators" + after.replace(field, " " * len(field)),
    ) == runtime.parse(
        "iosxe", command, before + "Merged locators" + after.replace(field, "-")
    )


def test_blank_database_source(runtime: Muninn) -> None:
    """Retain both words of a state starting one space before its heading."""
    command = "show lisp instance-id 7000 ipv4 database config-propagation"
    output = _capture(command)
    assert runtime.parse(
        "iosxe", command, output.replace("cfg-intf", " " * 8)
    ) == runtime.parse("iosxe", command, output.replace("cfg-intf", "-"))


@pytest.mark.parametrize("ids", ["N/A , 10", "10 , not set"])
def test_partial_subscriber_affinity(runtime: Muninn, ids: str) -> None:
    """Keep the reported affinity ID on either side of a placeholder."""
    command = "show lisp instance-id 4100 ipv4 subscriber"
    output = _capture(command, "002").replace("200 , 10", ids)
    data = runtime.parse("iosxe", command, output)
    assert data["subscribers"]["10.10.10.10:19199"]["affinity_ids"] == [10]


def test_missing_publish_instance(runtime: Muninn) -> None:
    """Keep the instance label out of the publish mode when its value is blank."""
    command = "show lisp instance-id 21 ipv4 server name multisite"
    output = _capture(command).replace("instance-id 11", "instance-id ")
    sites = runtime.parse("iosxe", command, output)["sites"]
    entry = sites["multisite"]["requested_eid_prefixes"]["21"]["21.2.1.0/24"]
    assert entry["publish_mode"] == "publish-extranet"
    assert "publish_instance_id" not in entry


def test_subscription_detail_vlans(runtime: Muninn) -> None:
    """Keep the same subscription in two printed VLAN tables."""
    heading = _capture(_CLIENT).splitlines()[1].replace("1 entries", "2 entries")
    body = _capture(_DETAIL).split("2 entries", 1)[1]
    output = heading + body + "\n" + heading.replace("Vlan 101", "Vlan 102") + body
    data = runtime.parse("iosxe", _CLIENT + " address-resolution detail", output)
    vlans = data["routers"]["0"]["1023"]["vlans"]
    assert vlans["101"] == vlans["102"]
    assert "192.168.1.3/32" in vlans["101"]["prefixes"]


def test_wrapped_publisher_locator(runtime: Muninn) -> None:
    """Read a long IPv6 locator above its preference and state."""
    command = "show lisp instance-id 102 ipv6 publisher 22:22:22::22"
    output = _capture("show lisp instance-id 102 ipv6 publisher address")
    address = "2001:db8:1234:1234:1234:1234::1"
    output = output.replace("2001:2:2:2::2", address)
    assert runtime.parse("iosxe", command, output.replace(address, address + "\n")) == (
        runtime.parse("iosxe", command, output)
    )


@pytest.mark.parametrize(
    "command",
    [
        _CLIENT,
        _DETAIL,
        _SERVER + " detail",
        "show lisp locator-table default instance-id 4 named-services "
        "server subscription",
    ],
)
def test_subscription_echo_only(runtime: Muninn, command: str) -> None:
    """A command echo and prompt alone are not an empty subscription report."""
    echo = _capture(command).splitlines()[0]
    with pytest.raises(ParseError, match="Missing LISP report"):
        runtime.parse("iosxe", command, echo + "\nR1#")
