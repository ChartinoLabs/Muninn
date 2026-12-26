"""Edge cases for IOS-XE LISP IPv4 reports."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError


def _capture(case: str) -> str:
    return (
        Path(__file__).parent / "iosxe" / f"show_lisp_{case}" / "input.txt"
    ).read_text()


def test_new_locator_state_and_blank_metric() -> None:
    """Do not constrain status words or turn an empty metric into zero."""
    raw = _capture("instance-id_111_ipv4_map-cache/001_metric")
    result = Muninn().parse(
        "ios-xe",
        "show lisp instance-id 111 ipv4 map-cache",
        raw.replace("admin-down", "unreachable"),
    )
    peers = result["routers"]["0"]["111"]["prov"]["prefixes"]["0.0.0.0/0"]["petrs"]
    assert peers["21.21.21.21"]["state"] == "unreachable"
    assert "metric" not in peers["21.21.21.21"]
    assert peers["24.24.24.24"]["metric"] == 0


@pytest.mark.parametrize("replacement", ["unreadable row", "duplicate"])
def test_bad_registration(replacement: str) -> None:
    """Never skip a broken row or overwrite a registration."""
    raw = _capture("instance-id_4100_ipv4_server/001_mixed_registrations")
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
    raw = _capture(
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
    raw = _capture("instance-id_all_ipv4_server_config-propagation/001_empty_sections")
    with pytest.raises(EmptyOutputError):
        Muninn().parse(
            "ios-xe",
            "show lisp instance-id 7100 ipv4 server config-propagation",
            raw.strip().splitlines()[-1],
        )


def test_sparse_publisher() -> None:
    """A blank type or PubSub state must not consume a word of the state."""
    raw = _capture("0_instance-id_4100_ipv4_publisher/001_sessions")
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
    raw = _capture("instance-id_4100_ipv4_publication/001_publishers")
    raw = raw.replace("total 2", "total --").replace(
        "11.11.11.11     -", "                21"
    )
    result = Muninn().parse(
        "ios-xe", "show lisp instance-id 4100 ipv4 publication", raw
    )
    table = result["routers"]["0"]["4100"]["red"]
    assert "entries_total" not in table
    assert table["prefixes"]["192.168.1.71/32"]["100.100.100.100"] == {
        "last_published": "3d20h",
        "encap_iid": "21",
    }


def test_imported_route_columns() -> None:
    """Blank Cache/DB must not shift State into it."""
    raw = _capture("instance-id_102_ipv4_route-import_map-cache/001_static")
    raw = raw.replace("limit 5000", "limit N/A").replace(
        "           installed", "campus                idle"
    )
    result = Muninn().parse(
        "ios-xe", "show lisp instance-id 102 ipv4 route-import map-cache", raw
    )
    table = result["instances"]["102"]["blue"]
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
    raw = _capture("instance-id_4100_ipv4_server/001_mixed_registrations")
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
    raw = _capture("instance-id_111_ipv4_map-cache/001_metric")
    raw = raw.replace("255/50", "-/50").replace("-         0", "          0")
    result = Muninn().parse("ios-xe", "show lisp instance-id 111 ipv4 map-cache", raw)
    peers = result["routers"]["0"]["111"]["prov"]["prefixes"]["0.0.0.0/0"]["petrs"]
    assert "priority" not in peers["21.21.21.21"]
    assert peers["24.24.24.24"]["metric"] == 0
    assert "encap_iid" not in peers["24.24.24.24"]


def test_placeholder_counters() -> None:
    """Preserve bytes and change times beside unavailable counters."""
    raw = _capture("instance-id_4100_ipv4_map-cache_194.168.1.72_32/001_counters")
    raw = (
        raw.replace("57553(", "N/A(")
        .replace("count: 1", "count: -")
        .replace("2ms", "--ms")
    )
    result = Muninn().parse(
        "ios-xe", "show lisp instance-id 4100 ipv4 map-cache 194.168.1.72/32", raw
    )
    entry = result["routers"]["0"]["4100"]["red"]["prefixes"]["194.168.1.72/32"]
    assert "packets_out" not in entry and entry["bytes_out"] == 5755300
    peer = entry["locators"]["22.22.22.22"]
    assert "up_down_state_change_count" not in peer and "rtt_ms" not in peer
    assert peer["last_up_down_state_change"] == "00:34:10"


def test_publication_placeholders() -> None:
    """Omit missing epochs, path lengths, and RDP cells."""
    raw = _capture("instance-id_4100_ipv4_publication_192.168.1.0_24/001_merged")
    raw = (
        raw.replace("epoch 0", "epoch --")
        .replace("[-]", "")
        .replace("0       100.44", "-       100.44")
    )
    result = Muninn().parse(
        "ios-xe", "show lisp instance-id 4100 ipv4 publication 192.168.1.0/24", raw
    )
    entry = result["routers"]["0"]["4100"]["red"]["192.168.1.0/24"]
    assert "entry_epoch" not in entry["publishers"]["100.44.44.44:4342"]
    assert (
        "rdp_length" not in entry["merged_locators"]["100.154.154.154"]["100.44.44.44"]
    )


def test_publisher_epochs() -> None:
    """A down publisher may have unavailable epochs and weights."""
    raw = _capture("instance-id_4099_ipv4_publisher_203.203.203.203/001_entries")
    raw = (
        raw.replace("Established", "Idle")
        .replace("epoch 0", "epoch -")
        .replace("Epoch: 0", "Epoch: --")
        .replace("255/10", "255/-")
    )
    result = Muninn().parse(
        "ios-xe", "show lisp instance-id 4099 ipv4 publisher 203.203.203.203", raw
    )
    table = result["instances"]["4099"]["vrfs"]["red"]
    assert table["publisher_state"] == "Idle" and "publisher_epoch" not in table
    entry = table["prefixes"]["0.0.0.0/0"]
    assert "epoch" not in entry
    assert entry["locators"]["203.203.203.203"] == {"priority": 255, "state": "up"}


def test_sparse_server_locator() -> None:
    """Keep the two-word scope aligned with blank status and weight."""
    raw = _capture("instance-id_4100_ipv4_server_192.168.1.0_24/001_merged")
    raw = (
        raw.replace("tag:    0", "tag:    -")
        .replace("yes    up", "yes      ")
        .replace("10/50", "10/--")
    )
    result = Muninn().parse(
        "ios-xe", "show lisp instance-id 4100 ipv4 server 192.168.1.0/24", raw
    )
    entry = result["instances"]["4100"]["site1"]["prefixes"]["192.168.1.0/24"]
    assert "routing_table_tag" not in entry
    assert entry["merged_locators"]["100.99.99.99"]["100.99.99.99:30343"] == {
        "local": "yes",
        "priority": 10,
        "scope": "IPv4",
    }


def test_garbage_after_missing_publisher() -> None:
    """Identify the unexpected row following a valid missing publisher reply."""
    raw = _capture(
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
    raw = _capture("instance-id_101_ipv4_publisher/001_type_legend")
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
    raw = _capture("instance-id_4100_ipv4_map-cache_50.1.0.0_16/001_affinity")
    raw = raw.replace("never/never", "N/A/never").replace("rtt 1ms", "rtt N/A")
    raw = raw.replace("Affinity-id: 211", "Affinity-id: --")
    result = Muninn().parse(
        "ios-xe", "show lisp instance-id 4100 ipv4 map-cache 50.1.0.0/16", raw
    )
    mapping = result["routers"]["0"]["4100"]["red"]["prefixes"]["50.1.0.0/16"]
    locator = mapping["locators"]["100.165.165.165"]
    assert locator["last_weight_change"] == "never"
    assert {"last_priority_change", "rtt_ms", "affinity_ids"}.isdisjoint(locator)


def test_missing_publish_instance() -> None:
    """Keep the publish mode when its instance ID is unavailable."""
    raw = _capture("instance-id_21_ipv4_publication_21.2.1.0_24/001_extranet")
    result = Muninn().parse(
        "ios-xe",
        "show lisp instance-id 21 ipv4 publication 21.2.1.0/24",
        raw.replace("instance-id 11", "instance-id --"),
    )
    entry = result["routers"]["0"]["21"]["sub1"]["21.2.1.0/24"]
    peer = entry["publishers"]["1.2.1.1:4342"]
    assert (
        peer["publish_mode"] == "publish-extranet" and "publish_instance_id" not in peer
    )
