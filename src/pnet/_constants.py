"""Named values for packet fields, with the same values as in pnet."""

from enum import EnumType, IntEnum, IntFlag
from operator import index

# Type checkers take this name for True. Importing `typing` would add 2 ms to the
# 4 ms that `import pnet.packet` takes.
TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import ClassVar, Self


class NumberType(EnumType):
    """Finds only numbers with a name, in every version of Python."""

    def __contains__(cls, value: object) -> bool:
        try:
            return value in cls._value2member_map_
        except TypeError:
            return False  # The value has no hash, such as a list.


class Number(IntEnum, metaclass=NumberType):
    """The numbers of a field with this many bits, of which some have a name.

    A number without a name is still a member, such as `ICMPv6Type(143)`, but
    iteration leaves it out.
    """

    _largest: "ClassVar[int]"

    def __init_subclass__(cls, *, bits: int) -> None:
        super().__init_subclass__()
        cls._largest = (1 << bits) - 1

    @classmethod
    def _missing_(cls, value: object) -> "Self | None":
        try:
            number = int(index(value))  # type: ignore[arg-type]
        except TypeError:
            return None
        if not 0 <= number <= cls._largest:
            return None
        member = int.__new__(cls, number)
        member._name_ = f"UNKNOWN_{number}"
        member._value_ = number
        return member


class EtherType(Number, bits=16):
    """Protocol of an Ethernet payload."""

    IPV4 = 0x800
    ARP = 0x806
    WAKE_ON_LAN = 0x842
    TRILL = 0x22F3
    DECNET = 0x6003
    RARP = 0x8035
    APPLE_TALK = 0x809B
    AARP = 0x80F3
    IPX = 0x8137
    QNX = 0x8204
    IPV6 = 0x86DD
    FLOW_CONTROL = 0x8808
    COBRA_NET = 0x8819
    MPLS = 0x8847
    MPLS_MCAST = 0x8848
    PPPOE_DISCOVERY = 0x8863
    PPPOE_SESSION = 0x8864
    VLAN = 0x8100
    PBRIDGE = 0x88A8
    LLDP = 0x88CC
    PTP = 0x88F7
    CFM = 0x8902
    QINQ = 0x9100


class IPProtocol(Number, bits=8):
    """Protocol of an IP payload."""

    HOPOPT = 0
    ICMP = 1
    IGMP = 2
    GGP = 3
    IPV4 = 4
    ST = 5
    TCP = 6
    CBT = 7
    EGP = 8
    IGP = 9
    BBN_RCC_MON = 10
    NVP_II = 11
    PUP = 12
    ARGUS = 13
    EMCON = 14
    XNET = 15
    CHAOS = 16
    UDP = 17
    MUX = 18
    DCN_MEAS = 19
    HMP = 20
    PRM = 21
    XNS_IDP = 22
    TRUNK1 = 23
    TRUNK2 = 24
    LEAF1 = 25
    LEAF2 = 26
    RDP = 27
    IRTP = 28
    ISO_TP4 = 29
    NETBLT = 30
    MFE_NSP = 31
    MERIT_INP = 32
    DCCP = 33
    THREE_PC = 34
    IDPR = 35
    XTP = 36
    DDP = 37
    IDPR_CMTP = 38
    TP_PLUS_PLUS = 39
    IL = 40
    IPV6 = 41
    SDRP = 42
    IPV6_ROUTE = 43
    IPV6_FRAG = 44
    IDRP = 45
    RSVP = 46
    GRE = 47
    DSR = 48
    BNA = 49
    ESP = 50
    AH = 51
    INLSP = 52
    SWIPE = 53
    NARP = 54
    MOBILE = 55
    TLSP = 56
    SKIP = 57
    IPV6_ICMP = 58
    ICMPV6 = 58
    IPV6_NO_NXT = 59
    IPV6_OPTS = 60
    HOST_INTERNAL = 61
    CFTP = 62
    LOCAL_NETWORK = 63
    SAT_EXPAK = 64
    KRYPTOLAN = 65
    RVD = 66
    IPPC = 67
    DISTRIBUTED_FS = 68
    SAT_MON = 69
    VISA = 70
    IPCV = 71
    CPNX = 72
    CPHB = 73
    WSN = 74
    PVP = 75
    BR_SAT_MON = 76
    SUN_ND = 77
    WB_MON = 78
    WB_EXPAK = 79
    ISO_IP = 80
    VMTP = 81
    SECURE_VMTP = 82
    VINES = 83
    TTP_OR_IPTM = 84
    NSFNET_IGP = 85
    DGP = 86
    TCF = 87
    EIGRP = 88
    OSPFIGP = 89
    SPRITE_RPC = 90
    LARP = 91
    MTP = 92
    AX25 = 93
    IP_IP = 94
    MICP = 95
    SCC_SP = 96
    ETHERIP = 97
    ENCAP = 98
    PRIV_ENCRYPTION = 99
    GMTP = 100
    IFMP = 101
    PNNI = 102
    PIM = 103
    ARIS = 104
    SCPS = 105
    QNX = 106
    AN = 107
    IP_COMP = 108
    SNP = 109
    COMPAQ_PEER = 110
    IPX_IN_IP = 111
    VRRP = 112
    PGM = 113
    ZERO_HOP = 114
    L2TP = 115
    DDX = 116
    IATP = 117
    STP = 118
    SRP = 119
    UTI = 120
    SMP = 121
    SM = 122
    PTP = 123
    ISIS_OVER_IPV4 = 124
    FIRE = 125
    CRTP = 126
    CRUDP = 127
    SSCOPMCE = 128
    IPLT = 129
    SPS = 130
    PIPE = 131
    SCTP = 132
    FC = 133
    RSVP_E2E_IGNORE = 134
    MOBILITY_HEADER = 135
    UDP_LITE = 136
    MPLS_IN_IP = 137
    MANET = 138
    HIP = 139
    SHIM6 = 140
    WESP = 141
    ROHC = 142
    TEST1 = 253
    TEST2 = 254
    RESERVED = 255


class IPv4Flags(IntFlag):
    """Fragmentation flags of an IPv4 packet."""

    DONT_FRAGMENT = 0x2
    MORE_FRAGMENTS = 0x1


class IPv4OptionNumber(Number, bits=5):
    """Kinds of IPv4 options."""

    EOL = 0
    NOP = 1
    SEC = 2
    LSR = 3
    TS = 4
    ESEC = 5
    CIPSO = 6
    RR = 7
    SID = 8
    SSR = 9
    ZSU = 10
    MTUP = 11
    MTUR = 12
    FINN = 13
    VISA = 14
    ENCODE = 15
    IMITD = 16
    EIP = 17
    TR = 18
    ADDEXT = 19
    RTRALT = 20
    SDB = 21
    DPS = 23
    UMP = 24
    QS = 25
    EXP = 30


class TCPFlags(IntFlag):
    """Control flags of a TCP segment."""

    CWR = 0x80
    ECE = 0x40
    URG = 0x20
    ACK = 0x10
    PSH = 0x8
    RST = 0x4
    SYN = 0x2
    FIN = 0x1


class TCPOptionNumber(Number, bits=8):
    """Kinds of TCP options."""

    EOL = 0
    NOP = 1
    MSS = 2
    WSCALE = 3
    SACK_PERMITTED = 4
    SACK = 5
    TIMESTAMPS = 8


class ClassOfService(Number, bits=3):
    """Priorities of a VLAN tag, as defined in IEEE 802.1p."""

    BK = 1
    BE = 0
    EE = 2
    CA = 3
    VI = 4
    VO = 5
    IC = 6
    NC = 7


class ARPHardwareType(Number, bits=16):
    """Kinds of link in an ARP packet."""

    ETHERNET = 1


class ARPOperation(Number, bits=16):
    """Operations of an ARP packet."""

    REQUEST = 1
    REPLY = 2


class FlowControlOpcode(Number, bits=16):
    """Kinds of Ethernet flow control requests."""

    PAUSE = 1


class DHCPOperation(Number, bits=8):
    """Directions of a DHCP message."""

    REQUEST = 1
    REPLY = 2


class DHCPHardwareType(Number, bits=8):
    """Kinds of link in a DHCP message."""

    ETHERNET = 1


class ICMPType(Number, bits=8):
    """Kinds of ICMP messages."""

    ECHO_REPLY = 0
    DESTINATION_UNREACHABLE = 3
    SOURCE_QUENCH = 4
    REDIRECT_MESSAGE = 5
    ECHO_REQUEST = 8
    ROUTER_ADVERTISEMENT = 9
    ROUTER_SOLICITATION = 10
    TIME_EXCEEDED = 11
    PARAMETER_PROBLEM = 12
    TIMESTAMP = 13
    TIMESTAMP_REPLY = 14
    INFORMATION_REQUEST = 15
    INFORMATION_REPLY = 16
    ADDRESS_MASK_REQUEST = 17
    ADDRESS_MASK_REPLY = 18
    TRACEROUTE = 30


class ICMPEchoCode(Number, bits=8):
    """Codes of ICMP echo requests and replies."""

    NO_CODE = 0


class ICMPDestinationUnreachableCode(Number, bits=8):
    """Reasons why a packet could not be delivered."""

    DESTINATION_NETWORK_UNREACHABLE = 0
    DESTINATION_HOST_UNREACHABLE = 1
    DESTINATION_PROTOCOL_UNREACHABLE = 2
    DESTINATION_PORT_UNREACHABLE = 3
    FRAGMENTATION_REQUIRED_AND_DF_FLAG_SET = 4
    SOURCE_ROUTE_FAILED = 5
    DESTINATION_NETWORK_UNKNOWN = 6
    DESTINATION_HOST_UNKNOWN = 7
    SOURCE_HOST_ISOLATED = 8
    NETWORK_ADMINISTRATIVELY_PROHIBITED = 9
    HOST_ADMINISTRATIVELY_PROHIBITED = 10
    NETWORK_UNREACHABLE_FOR_TOS = 11
    HOST_UNREACHABLE_FOR_TOS = 12
    COMMUNICATION_ADMINISTRATIVELY_PROHIBITED = 13
    HOST_PRECEDENCE_VIOLATION = 14
    PRECEDENCE_CUTOFF_IN_EFFECT = 15


class ICMPTimeExceededCode(Number, bits=8):
    """Reasons why a packet was dropped on its way."""

    TIME_TO_LIVE_EXCEEDED_IN_TRANSIT = 0
    FRAGMENT_REASSEMBLY_TIME_EXCEEDED = 1


class ICMPv6Type(Number, bits=8):
    """Kinds of ICMPv6 messages."""

    DESTINATION_UNREACHABLE = 1
    PACKET_TOO_BIG = 2
    TIME_EXCEEDED = 3
    PARAMETER_PROBLEM = 4
    ECHO_REQUEST = 128
    ECHO_REPLY = 129
    ROUTER_SOLICIT = 133
    ROUTER_ADVERT = 134
    NEIGHBOR_SOLICIT = 135
    NEIGHBOR_ADVERT = 136
    REDIRECT = 137


class ICMPv6EchoCode(Number, bits=8):
    """Codes of ICMPv6 echo requests and replies."""

    NO_CODE = 0


class NDPCode(Number, bits=8):
    """Codes of neighbour discovery messages."""

    NO_CODE = 0


class NDPOptionType(Number, bits=8):
    """Kinds of neighbour discovery options."""

    SOURCE_LL_ADDR = 1
    TARGET_LL_ADDR = 2
    PREFIX_INFORMATION = 3
    REDIRECTED_HEADER = 4
    MTU = 5


class ICMPv6RouterAdvertFlags(IntFlag):
    """How hosts get an address, as a router says it."""

    MANAGED_ADDRESS_CONF = 0x80
    OTHER_CONF = 0x40


class ICMPv6NeighborAdvertFlags(IntFlag):
    """What the answer of a neighbour means."""

    ROUTER = 0x80
    SOLICITED = 0x40
    OVERRIDE = 0x20


class DNSClass(Number, bits=16):
    """Classes of DNS questions and records."""

    IN = 1
    CS = 2
    CH = 3
    HS = 4


class DNSType(Number, bits=16):
    """Types of DNS questions and records."""

    A = 1
    NS = 2
    MD = 3
    MF = 4
    CNAME = 5
    SOA = 6
    MB = 7
    MG = 8
    MR = 9
    NULL = 10
    WKS = 11
    PTR = 12
    HINFO = 13
    MINFO = 14
    MX = 15
    TXT = 16
    RP = 17
    AFSDB = 18
    X25 = 19
    ISDN = 20
    RT = 21
    NSAP = 22
    NSAP_PTR = 23
    SIG = 24
    KEY = 25
    PX = 26
    GPOS = 27
    AAAA = 28
    LOC = 29
    NXT = 30
    EID = 31
    NIMLOC = 32
    SRV = 33
    ATMA = 34
    NAPTR = 35
    KX = 36
    CERT = 37
    A6 = 38
    DNAME = 39
    SINK = 40
    OPT = 41
    APL = 42
    DS = 43
    SSHFP = 44
    IPSECKEY = 45
    RRSIG = 46
    NSEC = 47
    DNSKEY = 48
    DHCID = 49
    NSEC3 = 50
    NSEC3PARAM = 51
    TLSA = 52
    SMIMEA = 53
    HIP = 55
    NINFO = 56
    RKEY = 57
    TALINK = 58
    CDS = 59
    CDNSKEY = 60
    OPENPGPKEY = 61
    CSYNC = 62
    ZONEMD = 63
    SVCB = 64
    HTTPS = 65
    SPF = 99
    UINFO = 100
    UID = 101
    GID = 102
    UNSPEC = 103
    NID = 104
    L32 = 105
    L64 = 106
    LP = 107
    EUI48 = 108
    EUI64 = 109
    TKEY = 249
    TSIG = 250
    IXFR = 251
    AXFR = 252
    MAILB = 253
    MAILA = 254
    ANY = 255
    URI = 256
    CAA = 257
    AVC = 258
    DOA = 259
    AMTRELAY = 260
    TA = 32768
    DLV = 32769


class DNSOpcode(Number, bits=4):
    """What a DNS message asks for."""

    STANDARD_QUERY = 0
    INVERSE_QUERY = 1
    SERVER_STATUS_REQUEST = 2
    RESERVED = 3


class DNSRetcode(Number, bits=4):
    """How a DNS server answered."""

    NO_ERROR = 0
    FORMAT_ERROR = 1
    SERVER_FAILURE = 2
    RECORD_NOT_EXISTS = 3
    REQUEST_TYPE_UNSUPPORTED = 4
    SERVER_POLICY_ERROR = 5


class ECN(Number, bits=2):
    """Congestion notification in the IP header."""

    # The sender does not react to congestion.
    NOT_ECT = 0
    # It reacts at once, for low latency (RFC 9331).
    ECT1 = 1
    # It reacts as TCP does (RFC 3168).
    ECT0 = 2
    # A router on the way was congested.
    CE = 3


class FanoutType(Number, bits=8):
    """How Linux shares frames between the channels of a group."""

    # Packets of one connection arrive at the same channel.
    HASH = 0
    # Each channel in turn.
    LB = 1
    # By the processor that received the frame.
    CPU = 2
    # The first channel until it is full, then the next one.
    ROLLOVER = 3
    # At random.
    RND = 4
    # By the queue of the network card.
    QM = 5
