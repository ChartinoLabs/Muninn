"""Edge cases for IOS-XE QFP tables."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError

_PREFIX = "show platform hardware qfp active "


def _capture(suffix: str) -> str:
    directory = (_PREFIX + suffix).replace(" ", "_").replace("/", "_")
    return (
        Path(__file__).parent / "iosxe" / directory / "001_basic/input.txt"
    ).read_text()


@pytest.mark.parametrize(
    ("suffix", "old", "new"),
    [
        ("classification feature tcam-usage", "nat           5", "nat           bad"),
        ("datapath infra sw-cio", "8:", "4:"),
        ("datapath infra sw-distrib", "699898", "unreadable"),
        ("datapath infra sw-nic", "Queue 2:", "Queue 1:"),
        ("datapath utilization", "17632", "unreadable"),
        ("feature acl tree", "ACE Action Log:", "Unexpected action:"),
        ("datapath pmd ifdev", "Rx Desc Num", "bad descriptor"),
        ("datapath pmd ifdev", "Device         : RUNNING", "Device : -\nDevice : DOWN"),
        ("datapath pmd ifdev", "ALWAYS_MC_PROMISC", "garbage"),
        ("datapath pmd ifdev", "Queue 0      : 1024", "Queue 0 : -\nQueue 0 : 1024"),
    ],
)
def test_bad_row(runtime: Muninn, suffix: str, old: str, new: str) -> None:
    """Malformed and duplicate rows identify the offending input."""
    output = _capture(suffix).replace(old, new, 1)
    with pytest.raises(ParseError) as error:
        runtime.parse("ios-xe", _PREFIX + suffix, output)
    assert new.splitlines()[-1] in str(error.value)


def test_down_port(runtime: Muninn) -> None:
    """Keep new state words and omit missing sections and placeholders."""
    suffix = "datapath pmd ifdev"
    output = _capture(suffix).split("Attributes")[0]
    output = output.replace("Up (Up)", "Down (No carrier)").replace("RUNNING", "N/A")
    port = runtime.parse("ios-xe", _PREFIX + suffix, output)["ports"]["0"]
    assert port["state_information"]["oper_state"] == "Down (No carrier)"
    assert "device" not in port["state_information"]
    assert "configuration" not in port


def test_hqf_empty(runtime: Muninn) -> None:
    """Only the complete header-only reply counts as empty."""
    suffix = "datapath infrastructure sw-hqf"
    heading = _capture(suffix).split("HQF[")[0]
    with pytest.raises(EmptyOutputError):
        runtime.parse("ios-xe", _PREFIX + suffix, heading)
    with pytest.raises(EmptyOutputError):
        runtime.parse("ios-xe", _PREFIX + suffix, heading + "R1#")
    with pytest.raises(ParseError):
        runtime.parse("ios-xe", _PREFIX + suffix, heading + "bad row")


def test_more_subdevices(runtime: Muninn) -> None:
    """Two subdevices on the same CPP keep independent counters."""
    suffix = "datapath utilization"
    first = _capture(suffix)
    second = first.replace("Subdev 0", "Subdev 1").replace("17632", "-")
    result = runtime.parse("ios-xe", _PREFIX + suffix, first + "\n" + second)
    devices = result["cpps"]["0"]["subdevices"]
    assert devices["0"]["intervals"]["5_min"]["output_non_priority_bps"] == 17632
    assert "output_non_priority_bps" not in devices["1"]["intervals"]["5_min"]


@pytest.mark.parametrize(
    ("suffix", "old", "new", "path"),
    [
        (
            "classification feature class-group ce_data cce 7232096 "
            "interface GigabitEthernet0/0/0 input brief",
            "key pos: 0",
            "key pos: N/A",
            "keys.0.key_position",
        ),
        (
            "classification feature tcam-usage",
            "2           0",
            "            0",
            "clients.nat.5.vmr_160bit",
        ),
        ("datapath infra sw-cio", "121   5120", "121", "credits_usage.1.4.total"),
        (
            "datapath infra sw-cio",
            "0.73",
            "    ",
            "core_utilization.cores.1.pp_percent",
        ),
        (
            "datapath infra sw-cio",
            "95292.2911",
            "-",
            "core_utilization.preceding_seconds",
        ),
        (
            "datapath infra sw-distrib",
            "699898",
            "      ",
            "rx_stats.0.ports.4.processors.0.flushes",
        ),
        ("datapath infra sw-distrib", "4939494", "", "rx_stats.2.ports.2.credit_err"),
        ("datapath infra sw-distrib", "Inactive PPEs: 4-9", "", "inactive_ppes"),
        (
            "datapath infra sw-distrib",
            "GigabitEthernet0/0/0",
            "-",
            "rx_stats.0.ports.4.interface",
        ),
        ("datapath infra sw-nic", "1498020", "not set", "devices.fpe0.rx.bytes"),
        (
            "datapath infra sw-nic",
            "pkts/send 1",
            "",
            "devices.fpe0.tx.priorities.0.packets_per_send",
        ),
        ("datapath infrastructure sw-hqf", "13405", "--", "hqfs.0.mpsc_stats.enq_spin"),
        (
            "datapath infrastructure sw-pktmem",
            "util 27%",
            "util N/A",
            "pmd_pool.util_percent",
        ),
        ("feature acl tree", "acl-cg:2", "-", "protocols.IPV4.2.cgid"),
        ("datapath infrastructure time basic", "318359392", "unknown", "hb_input"),
        ("datapath infrastructure time basic", "timers popped 0", "", "timers_popped"),
        (
            "datapath utilization",
            "17632",
            "     ",
            "cpps.0.subdevices.0.intervals.5_min.output_non_priority_bps",
        ),
        (
            "feature acl tree",
            "Shared: 10",
            "Shared: -",
            "protocols.IPV4.2.shared_instances.0.reference_count",
        ),
    ],
)
def test_missing_value(
    runtime: Muninn, suffix: str, old: str, new: str, path: str
) -> None:
    """A blank or placeholder removes only the field it occupies."""
    output = _capture(suffix)
    expected = runtime.parse("ios-xe", _PREFIX + suffix, output)
    entry = expected
    *parents, field = path.split(".")
    for parent in parents:
        entry = entry[parent]
    del entry[field]
    edited = output.replace(old, new, 1)
    assert runtime.parse("ios-xe", _PREFIX + suffix, edited) == expected


@pytest.mark.parametrize(
    "client", ["longclientname", "longerclientname\n              "]
)
def test_tcam_client(runtime: Muninn, client: str) -> None:
    """A full or wrapped client column leaves the ID intact."""
    suffix = "classification feature tcam-usage"
    output = _capture(suffix).replace("nat           ", client)
    clients = runtime.parse("ios-xe", _PREFIX + suffix, output)["clients"]
    assert clients[client.strip()]["5"]["total_cells"] == 4


@pytest.mark.parametrize(
    ("suffix", "marker", "field"),
    [
        ("datapath infra sw-cio", "Core Utilization", "core_utilization"),
        ("datapath infra sw-distrib", "PPE Being Helped", "processed"),
        ("datapath infra sw-nic", "TX Queue", "tx_queues"),
        ("datapath infrastructure sw-hqf", "HQF[0] mpsc", "mpsc_stats"),
        ("datapath infrastructure sw-pktmem", "PMD buffer size", "pmd_buffers"),
        ("datapath utilization", "Crypto/IO", "crypto_load_pct"),
    ],
)
def test_absent_section(runtime: Muninn, suffix: str, marker: str, field: str) -> None:
    """Omit an absent final section even when earlier counters are present."""
    output = _capture(suffix).split(marker)[0]
    result = runtime.parse("ios-xe", _PREFIX + suffix, output)
    assert result and field not in str(result)


def test_missing_rate(runtime: Muninn) -> None:
    """An omitted bit rate does not change the next row's direction or units."""
    suffix = "datapath utilization"
    lines = _capture(suffix).splitlines()
    del lines[10]
    result = runtime.parse("ios-xe", _PREFIX + suffix, "\n".join(lines))
    interval = result["cpps"]["0"]["subdevices"]["0"]["intervals"]["5_min"]
    assert "output_non_priority_bps" not in interval
    assert interval["output_bps"] == 17632
