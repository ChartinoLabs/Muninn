"""IOS-XE FED QoS command forms, sparse output and malformed rows."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_HARDWARE = "show platform hardware fed"
_SOFTWARE = "show platform software fed"
_STATS = f"{_HARDWARE} switch active qos queue stats interface HundredGigE1/0/5"
_TARGET = f"{_SOFTWARE} active qos policy target status"
_QUEUE = f"{_HARDWARE} active qos queue"
_INTERFACE = f"{_SOFTWARE} active qos interface"
_RECYCLE = f"{_QUEUE} config internal port_type recycle-port port_num all asic 0"
_POLICER = f"{_HARDWARE} standby qos queue stats internal cpu policer"
_QUEUE_SDK = f"{_INTERFACE} GigabitEthernet2/0/2 egress type-queue sdk detailed"
_QUEUE_NPI = f"{_INTERFACE} GigabitEthernet2/0/2 egress type-queue npi detailed"
_INGRESS_SDK = f"{_INTERFACE} FiftyGigE2/0/67 ingress sdk detailed"
_ACTION = "profiles 0x9E0 acls IPV4 entries 0 result_action"


def _capture(command: str) -> str:
    directory = command.replace(" ", "_").replace("/", "_")
    return next(
        (Path(__file__).parent / "iosxe" / directory).glob("001_*/input.txt")
    ).read_text()


@pytest.mark.parametrize(
    ("command", "marker"),
    [
        (_STATS, "SMS Bytes"),
        (_TARGET, "SET_INHW"),
        (_POLICER, "DOT1X"),
        (
            f"{_HARDWARE} active qos scheduler sdk interface HundredGigE1/0/5",
            "RR Weights",
        ),
        (_INGRESS_SDK, "Class id:"),
        (_QUEUE_NPI, "Queue limit:"),
    ],
)
def test_invalid_row(runtime: Muninn, command: str, marker: str) -> None:
    """Reject unexpected data inside each table or section."""
    rows = _capture(command).splitlines()
    index = next(i for i, row in enumerate(rows) if marker in row)
    rows.insert(index, "unreadable row")
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("iosxe", command, "\n".join(rows))


def test_standby_and_missing_counter(runtime: Muninn) -> None:
    """An unavailable packet count leaves the byte count in place."""
    output = _capture(_STATS).replace("1194566957", "N/A", 1)
    for mode in ("active", "standby", "switch 7", "switch standby"):
        command = f"{_HARDWARE} {mode} qos queue stats interface Hu1/0/5"
        result = runtime.parse("iosxe", command, output)
        assert result["voqs"]["0"]["enqueued"] == {"bytes": 78841419162}


def test_target_states_and_duplicates(runtime: Muninn) -> None:
    """Accept new states and reject an exact duplicate target."""
    output = _capture(_TARGET).replace("SET_INHW", "DOWN")
    policies = runtime.parse("iosxe", _TARGET, output)["policies"]
    for name in ("PARENT", "CHILD"):
        state = policies[name]["FortyGigabitEthernet1/0/5"]["OUT"]
        assert state["operational_state"] == "DOWN"
    duplicate = next(row for row in output.splitlines() if "CHILD" in row)
    with pytest.raises(ParseError, match="CHILD"):
        runtime.parse("iosxe", _TARGET, output + "\n" + duplicate)


@pytest.mark.parametrize("missing", ["mark", "police", "queue"])
def test_target_placeholder(runtime: Muninn, missing: str) -> None:
    """Keep slash-separated counts aligned when one value contains a slash."""
    command = f"{_SOFTWARE} active qos policy target brief"
    counts = {"mark": 0, "police": 21, "queue": 0}
    cells = ["N/A" if key == missing else str(n) for key, n in counts.items()]
    raw = _capture(command).replace("0/21/0", "/".join(cells), 1)
    result = runtime.parse("iosxe", command, raw)
    target = result["policies"]["system-cpp-policy"]["Control Plane"]["OUT"]
    assert missing not in target
    for key, value in counts.items():
        if key != missing:
            assert target[key] == value


def test_scheduler_missing_rate(runtime: Muninn) -> None:
    """Distinguish an unavailable rate from named rate and burst settings."""
    command = f"{_HARDWARE} switch 2 qos scheduler sdk interface FiftyGigE2/0/31"
    raw = _capture(command).replace("UNLIMITED", "N/A", 1)
    result = runtime.parse("iosxe", command, raw)
    group = result["system_ports"]["1945"]["OQPG-7"]
    assert "cir" not in group
    assert group["burst"] == "DEFLT"
    assert group["tx_cir"] == "UNLIMITED"


@pytest.mark.parametrize(
    ("command", "printed", "path"),
    [
        (_RECYCLE, "Is Empty       : Yes", "is_empty"),
        (_RECYCLE, "Is Reserved            : Yes", "profiles 284(0x11C) is_reserved"),
        (_POLICER, "DOT1X Auth                  Yes", "queues 0 enabled"),
        (_POLICER, "Inter FED Traffic           No", "second_level_config 7 enabled"),
        (_QUEUE_NPI, "Null Bind: True", "tcg tccgs 0 null_bind"),
        (_QUEUE_NPI, "Default queue: True", "tcg tccgs 2 actions 0 default_queue"),
        (
            _QUEUE_SDK,
            "Programmable: False",
            "profiles 0x1EB bind scheduler programmable",
        ),
        (_QUEUE_SDK, "Empty: False", "profiles 0x1EB bind voq_set empty"),
        (
            f"{_INTERFACE} HundredGigE1/0/5 ingress npd",
            "G     N",
            "profiles 0x82E tables DSCP 0 meter",
        ),
        (
            f"{_INTERFACE} Hu1/0/5 egress npd detailed",
            "0      Y",
            "profiles 0xFF tables DSCP 0 ile",
        ),
        (_INGRESS_SDK, "Overwrite PHB: N", f"{_ACTION} overwrite_phb"),
        (_INGRESS_SDK, "Overwrite QOS Group: N", f"{_ACTION} overwrite_qos_group"),
        (_INGRESS_SDK, "Overwrite Encap: N", f"{_ACTION} overwrite_encap"),
        (_INGRESS_SDK, "Overwrite Fwd Tag: N", f"{_ACTION} overwrite_fwd_tag"),
        (_INGRESS_SDK, "Meter Enabled: Y", f"{_ACTION} meter_enabled"),
    ],
)
def test_boolean_fields(runtime: Muninn, command: str, printed: str, path: str) -> None:
    """Check both spellings, a missing value and a flag from the wrong pair."""
    raw = _capture(command)
    assert printed in raw
    prefix, _, word = printed.rpartition(" ")
    pairs = (("True", "False"), ("Yes", "No"), ("Y", "N"))
    positive, negative = next(pair for pair in pairs if word in pair)
    opposite = negative if word == positive else positive

    def parse(value: str) -> dict:
        output = raw.replace(printed, f"{prefix} {value}", 1)
        return runtime.parse("iosxe", command, output)

    expected = parse(word)
    entry = expected
    *keys, field = path.split()
    for key in keys:
        entry = entry[int(key)] if isinstance(entry, list) else entry[key]
    assert entry[field] is (word == positive)
    entry[field] = not entry[field]
    assert parse(opposite) == expected
    del entry[field]
    assert parse("-") == expected
    invalid = "Yes" if word in ("Y", "N") else "Y"
    with pytest.raises(ParseError, match=f"Invalid flag: .*{invalid}"):
        parse(invalid)


@pytest.mark.parametrize(
    ("command", "before", "after", "path"),
    [
        (_STATS, "78841419162", "", "voqs 0 enqueued bytes"),
        (
            f"{_QUEUE} config interface Te1/0/1",
            "0       0     892",
            "0             892",
            "thresholds 0 weight0",
        ),
        (
            f"{_QUEUE} config interface Te1/0/1",
            "1023      1023",
            "          1023",
            "port_shaping shaping_step",
        ),
        (
            _QUEUE_SDK,
            "size 8",
            "size -",
            "profiles 0x1EB bind voq_set size",
        ),
        (
            _QUEUE_SDK,
            "Empty: False",
            "Empty: N/A",
            "profiles 0x1EB bind voq_set empty",
        ),
        (_STATS, "SMS Bytes |         0", "SMS Bytes |", "voqs 0 slices 0 sms_bytes"),
        (
            f"{_QUEUE} stats oq multicast interface HundredGigE1/0/5 oq_id 7",
            "452993529",
            "",
            "enqueued packets",
        ),
        (
            f"{_QUEUE} stats interface Hu1/0/13",
            "13114",
            "     ",
            "enqueue_counters queues 0 enqueue_th1_bytes",
        ),
        (
            f"{_QUEUE} label2qmap qmap-egress-data interface Hu1/0/5",
            "1         2   0",
            "1             0",
            "labels 0 threshold",
        ),
        (
            f"{_QUEUE} config interface Te1/0/1",
            "2688      En",
            "2688",
            "buffers 0 q_enable",
        ),
        (
            f"{_HARDWARE} switch active qos dscp-cos counters interface Hu1/0/5",
            "50029",
            "     ",
            "ingress cos 0 frames",
        ),
        (
            f"{_HARDWARE} switch active qos dscp-cos counters interface Hu1/0/5",
            "50029         0",
            "50029",
            "ingress cos 0 bytes",
        ),
        (
            f"{_SOFTWARE} active qos policy summary",
            "22     33",
            "22       ",
            "policies system-cpp-policy targets",
        ),
        (
            f"{_INTERFACE} HundredGigE1/0/5 ingress npd",
            "G     N      3",
            "G            3",
            "profiles 0x82E tables DSCP 0 meter",
        ),
        (
            f"{_HARDWARE} active qos schedule interface FiftyGigE2/0/45.2",
            "20000000000",
            "N/A",
            "interface_scheduler CIR credit",
        ),
        (
            f"{_HARDWARE} switch 2 qos scheduler sdk interface FiftyGigE2/0/31",
            "C(16",
            "C(--",
            "interface_rates 1941 C-R wfq_c",
        ),
        (
            f"{_INTERFACE} TenGigabitEthernet1/0/1 ingress npd detailed",
            "Protocol/Mask: 0x0/0x0",
            "Protocol/Mask: 0x0/N/A",
            "acls IPV4 entries 0 protocol_mask",
        ),
        (
            f"{_INTERFACE} GigabitEthernet2/0/2 egress type-queue npd detailed",
            "priority 1",
            "priority -",
            "profiles 0x1EB priority_queues",
        ),
        (
            _QUEUE_NPI,
            "CIR: 100000000",
            "CIR: N/A",
            "tcg tccgs 0 actions 0 shape_cir",
        ),
        (
            f"{_INTERFACE} HundredGigE1/0/3 ingress npi detailed",
            "Default value: 0",
            "Default value: -",
            "tcg tccgs 0 actions 0 table_map default_value",
        ),
    ],
)
def test_sparse_values(
    runtime: Muninn,
    command: str,
    before: str,
    after: str,
    path: str,
) -> None:
    """Omit only the missing cell and retain its neighbor."""
    raw = _capture(command)
    assert before in raw
    expected = runtime.parse("iosxe", command, raw)
    entry = expected
    *keys, missing = path.split()
    for key in keys:
        entry = entry[int(key)] if isinstance(entry, list) else entry[key]
    del entry[missing]
    assert runtime.parse("iosxe", command, raw.replace(before, after, 1)) == expected


def test_cpu_queue_blanks(runtime: Muninn) -> None:
    """A blank column must not absorb a queue name or the last policer ID."""
    command = _POLICER
    raw = (
        _capture(command)
        .replace("Yes", "   ", 1)
        .replace("17000     17000", "17000")
        .replace("13      21      L2 LVX", "13              L2 LVX")
    )
    result = runtime.parse("iosxe", command, raw)
    assert result["queues"]["0"]["queue_name"] == "DOT1X Auth"
    assert "enabled" not in result["queues"]["0"]
    assert result["second_level_config"]["11"]["queue_name"] == "L2 LVX Data Pack"
    assert "level_2" not in result["second_level_config"]["11"]
    assert result["settings"]["20"] == {
        "level_1": ["1", "2", "8"],
        "default_rate": 17000,
    }


def test_multicast_wrap(runtime: Muninn) -> None:
    """Join a wrapped queue ID and retain an interface with no queue."""
    command = f"{_HARDWARE} active qos queue stats oq multicast attach"
    raw = (
        _capture(command)
        .replace("HundredGigE1/0/5 ", "HundredGigabitEthernet1/0/5\n ", 1)
        .replace("HundredGigE1/0/5              5", "Gi1/0/1")
    )
    assert runtime.parse("iosxe", command, raw)["interfaces"] == {
        "HundredGigabitEthernet1/0/5": ["6"],
        "GigabitEthernet1/0/1": [],
    }


@pytest.mark.parametrize("iif", ["-", " " * 16])
def test_sparse_target(runtime: Muninn, iif: str) -> None:
    """Allow an unavailable IIF, blank tccg count and absent handle."""
    command = f"{_SOFTWARE} active qos policy target brief"
    raw = (
        _capture(command)
        .replace("0x00000001000001", iif)
        .replace("22     0", "       0", 1)
        .replace("0x7f76a395ca08", "")
    )
    entry = runtime.parse("iosxe", command, raw)["policies"]["system-cpp-policy"][
        "Control Plane"
    ]["OUT"]
    assert not {"iif_id", "handle", "tccg"}.intersection(entry)
    assert entry["child"] == 0


@pytest.mark.parametrize("separator", ["", "\r\n  "])
def test_target_wrap(runtime: Muninn, separator: str) -> None:
    """An overlong name can fill the column or push its ID to the next line."""
    name = "FortyGigabitEthernet1/0/5"
    raw = _capture(_TARGET).replace(name + " ", name + separator)
    assert (
        runtime.parse("iosxe", _TARGET, raw)["policies"]["PARENT"][name]["OUT"][
            "iif_id"
        ]
        == "0x0000000000000e"
    )


def test_sparse_voq_config(runtime: Muninn) -> None:
    """Disabled RED can lack coefficients and thresholds."""
    command = _RECYCLE
    raw = _capture(command).replace("1.000000", "N/A")
    raw = "\n".join(
        row
        for row in raw.splitlines()
        if "Associated VOQ Offsets" not in row and "RED Drop thresholds" not in row
    )
    profile = runtime.parse("iosxe", command, raw)["profiles"]["284(0x11C)"]
    assert "associated_voq_offsets" not in profile
    assert "red_ema_coefficient" not in profile["queue_user_config"]
    assert profile["queue_hw_values"] == {"red_action": "Drop"}


def test_partial_slice_table(runtime: Muninn) -> None:
    """Missing HBM rows leave the SMS readings intact."""
    raw = "\n".join(row for row in _capture(_STATS).splitlines() if "HBM" not in row)
    slices = runtime.parse("iosxe", _STATS, raw)["voqs"]["0"]["slices"]
    assert slices["0"] == {"sms_bytes": 0}


def test_scheduler_branch_type(runtime: Muninn) -> None:
    """Keep an unfamiliar scheduler type with punctuation."""
    command = f"{_HARDWARE} switch 2 qos scheduler sdk interface FiftyGigE2/0/31"
    raw = _capture(command).replace("WFQ( ", "New-WFQ( ")
    hierarchy = runtime.parse("iosxe", command, raw)["oqhse"]
    assert hierarchy["1946"]["branches"]["Left"]["scheduling_type"] == "New-WFQ"


@pytest.mark.parametrize("column", ["0/21/0", "VALID,SET_INHW"])
def test_blank_target_group(runtime: Muninn, column: str) -> None:
    """Keep the handle when the preceding column is blank."""
    command = f"{_SOFTWARE} active qos policy target brief"
    output = _capture(command).replace(column, " " * len(column), 1)
    target = runtime.parse("iosxe", command, output)["policies"]["system-cpp-policy"][
        "Control Plane"
    ]["OUT"]
    assert target["handle"] == "0x7f76a395ca08"
    assert ("police" in target) == (column != "0/21/0")
    assert ("operational_state" in target) == (column != "VALID,SET_INHW")


@pytest.mark.parametrize("command", [_TARGET, f"{_SOFTWARE} active qos policy summary"])
def test_missing_policy_key(runtime: Muninn, command: str) -> None:
    """A placeholder cannot identify a policy."""
    with pytest.raises(ParseError, match="Missing policy name"):
        runtime.parse(
            "iosxe", command, _capture(command).replace("system-cpp-policy", "-", 1)
        )
