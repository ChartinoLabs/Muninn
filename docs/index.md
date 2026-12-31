# Muninn

Muninn is a library that transforms unstructured network device CLI output into structured, type-hinted Python data structures.

## Why Muninn?

- **Standalone** - No framework dependencies. Install and use it in any Python project, at [about a sixth of Genie's size](getting-started/installation.md#install-footprint).
- **Simple API** - `Muninn().parse(os, command, output)` and you're done.
- **Well-tested** - Every parser has test cases with platform and software version metadata.
- **Type-aware** - Import individual parsers to get `TypedDict` return types that describe the parsed data structure, enabling IDE autocompletion and better AI-assisted coding.
- **Extensible** - Load your own local parsers alongside built-in ones.

## Quick Examples

### Auto-Discovering Parsers

Create a `Muninn` instance and call `parse()` with an OS identifier, the CLI command, and the raw output. Muninn automatically finds and runs the right parser:

```python
from typing import Any

import muninn

mn = muninn.Muninn()

raw_output = """
Neighbor ID     Pri   State           Dead Time   Address         Interface
10.1.1.1          1   FULL/DR         00:00:38    192.168.1.1     Ethernet1/1
10.1.1.2          1   FULL/BDR        00:00:33    192.168.1.2     Ethernet1/2
"""

result: dict[str, Any] = mn.parse("nxos", "show ip ospf neighbor", raw_output)
```

Returns:

```json
{
  "10.1.1.1": {
    "priority": 1,
    "state": "FULL/DR",
    "dead_time": "00:00:38",
    "address": "192.168.1.1",
    "interface": "Ethernet1/1"
  },
  "10.1.1.2": {
    "priority": 1,
    "state": "FULL/BDR",
    "dead_time": "00:00:33",
    "address": "192.168.1.2",
    "interface": "Ethernet1/2"
  }
}
```

### Using a Parser Directly

You can also import a specific parser and call it directly. This gives you access to the parser's `TypedDict` return type, which enables IDE autocompletion and helps AI coding assistants reason about the structure of the parsed data:

```python
from muninn.parsers.nxos.show_ip_ospf_neighbor import (
    ShowIpOspfNeighborParser,
    ShowIpOspfNeighborResult,
)

raw_output = """
Neighbor ID     Pri   State           Dead Time   Address         Interface
10.1.1.1          1   FULL/DR         00:00:38    192.168.1.1     Ethernet1/1
10.1.1.2          1   FULL/BDR        00:00:33    192.168.1.2     Ethernet1/2
"""

result: ShowIpOspfNeighborResult = ShowIpOspfNeighborParser.parse(raw_output)
# IDE autocompletion and type checking work here
```

## Supported Platforms

| Platform | OS Aliases |
|----------|-----------|
| Cisco ASA | `asa`, `cisco_asa` |
| Cisco NX-OS | `nxos`, `cisco_nxos`, `nexus`, `nx-os` |
| Cisco ISE (Identity Services Engine admin CLI) | `ise`, `cisco_ise` |
| Cisco SD-WAN controllers (Viptela OS CLI) | `viptela`, `cisco_viptela` |
| Cisco ACI (leaf and spine switches) | `aci`, `cisco_aci`, `aci-nxos` |
| Cisco AireOS | `cisco_aireos`, `aireos`, `cisco_wlc`, `cisco_wlc_ssh`, `wlc` |
| Cisco IOS-XE | `iosxe`, `cisco_iosxe`, `ios-xe` |
| Cisco IOS | `ios`, `cisco_ios` |
| Cisco IOS-XR | `iosxr`, `cisco_iosxr`, `ios-xr` |
| Alcatel-Lucent AOS | `alcatel_aos`, `alcatel-aos`, `omniswitch` |
| Arista EOS | `arista_eos`, `eos`, `arista` |
| Fortinet FortiOS | `fortinet_fortios`, `fortios`, `fortinet`, `fortigate` |
| Aruba AOS-CX | `aruba_aoscx`, `aoscx`, `aos-cx`, `aos_cx` |
| Check Point Gaia | `checkpoint_gaia`, `gaia`, `checkpoint` |
| Aruba ArubaOS (wireless controllers) | `aruba_arubaos`, `aruba_os`, `arubaos` |
| Brocade NetIron | `brocade_netiron`, `netiron`, `ironware` |
| Extreme EXOS | `extreme_exos`, `exos` |
| HP Comware | `hp_comware`, `comware`, `hpe_comware` |
| HP ProCurve | `hp_procurve`, `procurve`, `aruba_procurve` |
| Huawei SmartAX | `huawei_smartax`, `smartax` |
| Huawei VRP | `huawei_vrp`, `huawei`, `vrp` |
| Juniper Junos | `juniper_junos`, `junos`, `juniper` |
| Palo Alto PAN-OS | `paloalto_panos`, `panos`, `paloalto`, `pan-os` |
| MikroTik RouterOS | `mikrotik_routeros`, `mikrotik`, `routeros` |
| Nokia SR OS | `nokia_sros`, `sros`, `nokia`, `sr-os` |
| Ruckus FastIron | `ruckus_fastiron`, `brocade_fastiron`, `fastiron` |
| OneAccess OneOS | `oneaccess_oneos`, `oneos` |
| Linux | `linux` |

MikroTik RouterOS commands can be written as `ip address print`, `/ip address print` or `/ip/address/print`.

Browse all available parsers in the [Parser Library](library.md).

## Next Steps

- [Installation](getting-started/installation.md) - Install Muninn via `pip` or `uv`
- [Quick Start](getting-started/quickstart.md) - Walk through the basics of parsing CLI output
- [Configuration](user-guide/configuration.md) - Customize execution mode, parser paths, and fallback behavior
