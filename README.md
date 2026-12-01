# Network Sniffer

A Python script that captures live packets on a network interface, applies a simple rule to flag unusual traffic, and lists the devices connected to the local network.

> **Use responsibly:** only run this on networks you own or are authorised to monitor, with the consent of all host systems on the intranet.

## Features

- Captures live packets with PyShark
- Prints the timestamp, source, destination and protocol of IPv4 TCP/UDP packets
- Labels each of these packets `Safe packet` or `Attack detected`
- Discovers devices with an ARP scan and lists their IP and MAC addresses
- Reports when the device count rises or falls between scans

## Requirements

- Python 3 (written for Python 3.9.5)
- [Wireshark / TShark](https://www.wireshark.org/), used by PyShark to capture packets
- On Windows, [Npcap](https://npcap.com/)
- Administrator or root privileges

Install the Python packages:

```bash
pip install pyshark scapy numpy
```

## Configuration

Edit these values in `detect.py` to match your system:

| Setting | Location | Default | Meaning |
|---|---|---|---|
| `networkInterface` | `pack_anyls()` | `"Wi-Fi"` | Interface to capture on |
| `target_ip` | `ass_disass()` | `"192.168.43.1/24"` | Subnet to scan |
| `packet_count` | `pack_anyls()` | `10` | Packets captured per round |
| `r<2` | main loop | `2` | Number of rounds |

To list the available interfaces, run `tshark -D`.

## Usage

```bash
git clone https://github.com/DesertFox47/Network-sniffer.git
cd Network-sniffer
python detect.py
```

Each round captures 10 packets and then scans the network. The script runs two rounds and exits.

### Example output

The values below are illustrative.

```
listening on Wi-Fi
Tue Dec  1 14:00:00 2026 IP 192.168.43.10:51514 <-> 192.168.43.1:53 (UDP)
Tue Dec  1 14:00:00 2026	 Safe packet
 
...
Available devices in the network:
IP                  MAC
192.168.43.1        aa:bb:cc:dd:ee:ff
Total number of devices on the network 	1
 New devices joined
```

## How it works

1. **Capture:** `pack_anyls()` sniffs packets on the chosen interface. Packets without the required IPv4 and TCP/UDP fields are skipped.
2. **Check:** each packet is compared with the previous parsed packet. It is `Safe` if the source address, source port, destination address or destination port matches the same field of that packet. Otherwise it is flagged as an attack. The first parsed packet in each round is compared with itself.
3. **Scan:** `ass_disass()` broadcasts an ARP request to the subnet, waits up to 3 seconds and lists the devices that reply.
4. **Compare:** the device count is compared with the previous round. The first round starts from zero, so any device found is reported as new.

## Limitations

- **The detection rule is a basic heuristic.** It does not identify real attack signatures. Unrelated normal connections, and replies where source and destination are swapped, can be flagged, while malicious traffic sharing any one field is marked safe.
- IPv6 and non-TCP/UDP traffic is not analysed.
- Only device counts are compared, so one device leaving as another joins goes unnoticed.
- Settings are hard-coded, with no command-line options.
- Results are printed only and not logged.

## Author

Sourav S Adiga
