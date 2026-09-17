@"
# NetScope - Network Packet Analyzer

## CodSoft Internship - Task 1

NetScope is a Python-based network packet analyzer developed using Scapy. It captures network packets and analyzes basic packet information in real time.

## Features

- Captures network packets using Scapy
- Identifies common protocols such as TCP, UDP, ICMP, IP, IPv6 and ARP
- Extracts source and destination IP addresses
- Extracts source and destination ports for TCP and UDP packets
- Calculates packet size in bytes
- Displays packet information in a structured terminal table
- Exports analyzed results to a CSV file
- Masks IP addresses in displayed and exported results for privacy

## Technologies Used

- Python 3.14
- Scapy 2.7.0
- Npcap
- CSV

## Requirements

Install the required Python package using:

```bash
python -m pip install -r requirements.txt