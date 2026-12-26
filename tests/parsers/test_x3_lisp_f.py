"""Exercise IOS-XE LISP edge cases by changing individual captured rows."""

from pathlib import Path

import pytest

from muninn.exceptions import ParseError
from muninn.runtime import Muninn


def _capture(command: str) -> str:
    directory = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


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
    assert len(result["table"]["subscribers"]) == 2
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, output.replace("54123", "54087"))


def test_down_registration(runtime: Muninn) -> None:
    """An EID can report a new state without registration errors or ETRs."""
    output = _capture(_IPV6 + "server detail").split("Registration errors:")[0]
    result = runtime.parse(
        "iosxe", _IPV6 + "server name Shire", output.replace("complete", "down")
    )
    prefixes = result["instances"]["4100"]["Shire"]["prefixes"]
    entry = prefixes["2001:192:168:1::71/128"]
    assert entry["state"] == "down"
    assert "etrs" not in entry and "registration_errors" not in entry


def test_probe_and_counter_placeholders(runtime: Muninn) -> None:
    """An unavailable count leaves the probe timer and other counters intact."""
    command = _SERVICES + "map-cache firewall"
    output = _capture(command).replace("count: 2", "count: not set")
    result = runtime.parse("iosxe", command, output.replace("  up ", "  down "))
    mapping = result["routers"]["0"]["4"]["mappings"]["firewall"]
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
    assert tables["red"]["4100"]["entries"] == 1
    table = tables["blue"]["4100"]
    assert "entries" not in table
    row = table["subscriptions"]["2001:194:168:1::72/128"]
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
    row = result["routers"]["0"]["4100"]["subscriptions"][long]
    assert row["registration"] == prefix and "subscribers" not in row


@pytest.mark.parametrize("command", [_IPV6 + "smr", _IPV6 + "server detail"])
def test_repeated_instances(runtime: Muninn, command: str) -> None:
    """Keep distinct IIDs under the same router and reject a repeated IID."""
    block = "Output for router lisp 0 instance-id 4100\n" + _capture(command)
    second = block.replace("4100", "4101")
    router = runtime.parse("iosxe", command, block + "\n" + second)["routers"]["0"]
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
    assert result["routers"]["0"]["4"] == result["routers"]["0"]["5"]


def test_optional_subscriber_type(runtime: Muninn) -> None:
    """Preserve a peer even when the count and the type are absent."""
    command = _IPV6 + "subscriber"
    output = _capture(command).replace("Entries total 1", "").replace("IID", "", 1)
    table = runtime.parse("iosxe", command, output)["table"]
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
    mapping = result["routers"]["0"]["4"]["mappings"]["firewall"]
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
