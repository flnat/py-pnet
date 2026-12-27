"""A hand-assembled frame whose bytes are written out next to their meaning."""

ETHERNET_HEADER = bytes.fromhex(
    "001b44113ab7"  # destination
    "3c5282aabbcc"  # source
    "0800"  # IPv4
)
IPV4_HEADER = bytes.fromhex(
    "46"  # version 4, 6 words
    "b9"  # DSCP 46, ECN 1
    "0045"  # 69 bytes in total
    "1c46"  # identification
    "4000"  # don't fragment, offset 0
    "40"  # TTL 64
    "06"  # TCP
    "9122"  # checksum
    "c0a8010a"  # 192.168.1.10
    "5db8d822"  # 93.184.216.34
    "94040000"  # router alert option, value 0
)
TCP_HEADER = bytes.fromhex(
    "c350"  # port 50000
    "01bb"  # port 443
    "11223344"  # sequence
    "55667788"  # acknowledgement
    "a0"  # 10 words
    "12"  # SYN and ACK
    "fffe"  # window
    "abcd"  # checksum, wrong on purpose: parsing must not care
    "0007"  # urgent pointer
    "020405b4"  # maximum segment size 1460
    "01"  # padding
    "030307"  # window scale 7
    "0101"  # padding
    "080a0000000100000002"  # timestamps 1 and 2
)
PAYLOAD = b"hello"

SEGMENT = TCP_HEADER + PAYLOAD
PACKET = IPV4_HEADER + SEGMENT
FRAME = ETHERNET_HEADER + PACKET
