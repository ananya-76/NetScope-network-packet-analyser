from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, ARP, Ether
from datetime import datetime
import csv
from pathlib import Path


# Local results file
CSV_FILE = Path("captured_packets.csv")


def get_protocol(packet):
    """Identify the main protocol in the packet."""

    if packet.haslayer(TCP):
        return "TCP"
    elif packet.haslayer(UDP):
        return "UDP"
    elif packet.haslayer(ICMP):
        return "ICMP"
    elif packet.haslayer(ARP):
        return "ARP"
    elif packet.haslayer(IPv6):
        return "IPv6"
    elif packet.haslayer(IP):
        return "IP"

    return "Other"


def get_addresses(packet):
    """
    Extract source and destination addresses internally.

    These values are NEVER written directly to the
    terminal or CSV file.
    """

    if packet.haslayer(IP):
        return packet[IP].src, packet[IP].dst

    elif packet.haslayer(IPv6):
        return packet[IPv6].src, packet[IPv6].dst

    elif packet.haslayer(ARP):
        return packet[ARP].psrc, packet[ARP].pdst

    return "N/A", "N/A"


def mask_address(address):
    """Mask an address before displaying or saving it."""

    if address == "N/A":
        return address

    # IPv6
    if ":" in str(address):
        return "xxxx:xxxx:xxxx::xxxx"

    # IPv4
    return "xxx.xxx.xxx.xxx"


def get_ports(packet):
    """Extract TCP/UDP ports."""

    if packet.haslayer(TCP):
        return packet[TCP].sport, packet[TCP].dport

    elif packet.haslayer(UDP):
        return packet[UDP].sport, packet[UDP].dport

    return "-", "-"


def get_packet_data(packet):
    """
    Describe packet layers without exposing IP addresses,
    payload contents, URLs, or other sensitive information.
    """

    layers = []

    current = packet

    while current:
        layer_name = current.__class__.__name__

        if layer_name not in layers:
            layers.append(layer_name)

        current = current.payload

        if not current or current.__class__.__name__ == "NoPayload":
            break

    return " / ".join(layers)


def analyze_packet(packet, number):
    """Analyze one captured packet."""

    timestamp = datetime.now().strftime("%H:%M:%S")

    protocol = get_protocol(packet)

    # Real addresses are extracted for analysis...
    real_source, real_destination = get_addresses(packet)

    # ...but immediately masked before public display/storage.
    source = mask_address(real_source)
    destination = mask_address(real_destination)

    source_port, destination_port = get_ports(packet)

    packet_size = len(packet)

    packet_data = get_packet_data(packet)

    print(
        f"{number:<6}"
        f"{timestamp:<11}"
        f"{source:<25}"
        f"{destination:<25}"
        f"{protocol:<10}"
        f"{str(source_port):<12}"
        f"{str(destination_port):<15}"
        f"{packet_size:<8}"
    )

    return [
        number,
        timestamp,
        source,
        destination,
        protocol,
        source_port,
        destination_port,
        packet_size,
        packet_data
    ]


def save_to_csv(rows):
    """Save privacy-safe packet information to CSV."""

    headers = [
        "Packet No",
        "Time",
        "Source IP (Masked)",
        "Destination IP (Masked)",
        "Protocol",
        "Source Port",
        "Destination Port",
        "Size (bytes)",
        "Packet Data"
    ]

    with CSV_FILE.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.writer(file)

        writer.writerow(headers)
        writer.writerows(rows)


def main():

    print("=" * 125)
    print("                  NETSCOPE - NETWORK PACKET ANALYZER")
    print("=" * 125)

    print(
        "Educational packet analysis tool with "
        "privacy-safe output."
    )

    print()

    # Ask user how many packets to capture
    while True:

        try:

            count = int(
                input(
                    "How many packets should be captured? [20]: "
                )
                or "20"
            )

            if count > 0:
                break

            print("Please enter a number greater than 0.")

        except ValueError:

            print("Please enter a valid number.")

    print()
    print(f"Capturing {count} packets...")
    print(
        "Generate normal network traffic by opening "
        "or refreshing a website."
    )
    print()

    # Table heading
    print(
        f"{'No.':<6}"
        f"{'Time':<11}"
        f"{'Source IP':<25}"
        f"{'Destination IP':<25}"
        f"{'Protocol':<10}"
        f"{'Src Port':<12}"
        f"{'Dst Port':<15}"
        f"{'Size':<8}"
    )

    print("-" * 125)

    rows = []

    def process_packet(packet):

        number = len(rows) + 1

        row = analyze_packet(
            packet,
            number
        )

        rows.append(row)

    try:

        sniff(
            count=count,
            prn=process_packet,
            store=False
        )

    except PermissionError:

        print("\nPermission denied.")

        print(
            "Run VS Code or the terminal as Administrator "
            "and try again."
        )

    except Exception as error:

        print("\nPacket capture error:")
        print(error)

        print(
            "\nMake sure Npcap is installed correctly."
        )

    else:

        save_to_csv(rows)

        print()

        print("=" * 125)

        print(
            f"Capture complete. "
            f"{len(rows)} packets analyzed."
        )

        print(
            f" results saved to: "
            f"{CSV_FILE.resolve()}"
        )

        print("=" * 125)


if __name__ == "__main__":
    main()