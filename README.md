# 🦈 CShark - The Command-Line Packet Predator

A powerful, lightweight network packet sniffer written in C that captures and analyzes network traffic in real-time. CShark provides detailed packet analysis across multiple protocol layers (L2-L7) with an intuitive terminal-based interface.

## ✨ Features

### Core Capabilities
- **Real-time Packet Capture**: Capture live network traffic on any available interface
- **Multi-Protocol Support**: Analyze IPv4, IPv6, ARP, TCP, UDP, and more
- **Layer-by-Layer Analysis**: Detailed inspection from Ethernet (L2) to Application (L7) layers
- **Flexible Filtering**: Apply protocol and port-based filters (HTTP, HTTPS, DNS, TCP, UDP, ARP)
- **Session Management**: Save and review captured packets from previous sessions
- **Deep Packet Inspection**: Examine individual packets with comprehensive header breakdown

### Protocol Analysis
- **Ethernet (L2)**: MAC addresses, EtherType identification
- **IPv4 (L3)**: IP addresses, TTL, flags, fragment offset, TOS/DSCP/ECN
- **IPv6 (L3)**: Full IPv6 header parsing, flow labels, hop limits
- **ARP (L3)**: Operation types, hardware/protocol addresses
- **TCP (L4)**: Ports, sequence/acknowledgment numbers, flags (SYN, ACK, FIN, etc.), window size
- **UDP (L4)**: Ports, length, checksums
- **Application Layer (L7)**: Payload inspection with hex and ASCII display

### User Experience
- Interrupt handling (Ctrl+C) to gracefully stop captures
- Interactive menu system
- Packet identification by protocol (HTTP, HTTPS, DNS)
- Hex dump and ASCII representation of packet data
- Timestamp tracking with microsecond precision

## 🔧 Prerequisites

### System Requirements
- Linux-based operating system (tested on Ubuntu/Debian)
- GCC compiler
- libpcap library and development headers
- Root/sudo privileges (required for packet capture)

### Installation

#### Ubuntu/Debian
```bash
sudo apt-get update
sudo apt-get install libpcap-dev gcc make
```

#### Fedora/RHEL
```bash
sudo dnf install libpcap-devel gcc make
```

#### Arch Linux
```bash
sudo pacman -S libpcap gcc make
```

## 🚀 Building the Project

1. **Clone the repository**
```bash
git clone https://github.com/RISHUG18/CShark.git
cd CShark
```

2. **Compile**
```bash
make
```

3. **Clean build artifacts** (optional)
```bash
make clean
```

The Makefile will create an executable named `cshark`.

## 📖 Usage

### Running CShark

CShark requires root privileges to capture network packets:

```bash
sudo ./cshark
```

### Interactive Menu Options

Upon launching, CShark will:
1. Display all available network interfaces
2. Prompt you to select an interface
3. Present the main menu with the following options:

```
1. Start Sniffing (All Packets)    - Capture all traffic without filters
2. Start Sniffing (With Filters)   - Apply protocol/port filters
3. Inspect Last Session            - Review previously captured packets
4. Exit C-Shark                    - Quit the application
```

### Filtering Options

When selecting option 2 (filtered sniffing), you can filter by:
- **HTTP** (Port 80)
- **HTTPS** (Port 443)
- **DNS** (Port 53)
- **ARP**
- **TCP**
- **UDP**

### Packet Inspection

- During capture, packets are displayed in real-time with summary information
- Press **Ctrl+C** to stop capturing and return to the menu
- Use option 3 to review captured packets from the last session
- Select individual packets by ID for detailed analysis

### Example Output

#### Real-time Capture
```
Packet #42 | Timestamp: 1705512345.123456 | Length: 74 bytes
L2 (Ethernet): Dst MAC: AA:BB:CC:DD:EE:FF | Src MAC: 11:22:33:44:55:66 | EtherType: IPv4 (0x0800)
L3 (IPv4): Src IP: 192.168.1.100 | Dst IP: 8.8.8.8 | Protocol: UDP (17) | TTL: 64
L4 (UDP): Src Port: 54321 | Dst Port: 53 (DNS) | Length: 40 | Checksum: 0x1234
L7 (Payload): Identified as DNS on port 53 - 32 bytes
```

#### Detailed Packet Analysis
When inspecting individual packets, you'll see:
- Complete header breakdowns for each layer
- Flag interpretations
- Hex dumps of raw data
- ASCII representation of payload

## 📁 Project Structure

```
CShark/
├── cshark.c       # Main source code with packet capture and analysis logic
├── headers.h      # Header file with protocol definitions and constants
├── Makefile       # Build configuration
└── README.md      # This file
```

## 🔍 Technical Details

### Key Components

**`packet_handler()`**: Callback function invoked for each captured packet, performs real-time analysis

**`finalphase()`**: Deep packet inspection function for detailed analysis of individual packets

**`sniff()`**: Main capture orchestration function handling device setup, filtering, and packet loop

**Protocol Parsers**: Dedicated parsing for Ethernet, IPv4, IPv6, ARP, TCP, UDP headers

### Memory Management
- Stores up to 10,000 packets per session (configurable via `MAX_PACKETS`)
- Dynamic memory allocation for packet storage
- Automatic cleanup between sessions

### Signal Handling
- Graceful interrupt handling (Ctrl+C) during packet capture
- Prevents data loss and ensures clean return to menu
- EOF handling (Ctrl+D) for clean exit

## 🛡️ Permissions and Security

Network packet sniffing requires elevated privileges:
- Run with `sudo` or as root
- Only captures traffic visible to your network interface
- Does not perform man-in-the-middle attacks
- Designed for educational and diagnostic purposes

**⚠️ Warning**: Use this tool responsibly and only on networks you own or have explicit permission to monitor. Unauthorized packet sniffing may violate laws and regulations.

## 🐛 Known Limitations

- Maximum of 10,000 packets per session
- Packet capture limited to one interface at a time
- Promiscuous mode may not work on all network adapters
- Some advanced protocol features may not be fully decoded

## 🤝 Contributing

Contributions are welcome! Areas for improvement:
- Additional protocol support (ICMP, IGMP, etc.)
- Save captured packets to PCAP files
- Enhanced filtering with BPF expressions
- Statistics and traffic analysis features
- GUI wrapper

## 🙏 Acknowledgments

- Built using the [libpcap](https://www.tcpdump.org/) library
- Inspired by tools like Wireshark and tcpdump
- Protocol specifications from IETF RFCs

## 📧 Contact

**Author**: RISHUG18  
**Repository**: [github.com/RISHUG18/CShark](https://github.com/RISHUG18/CShark)

---

**Happy Packet Hunting! 🦈**