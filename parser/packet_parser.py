from datetime import datetime

from scapy.all import (
    Ether,
    ARP,
    IP,
    IPv6,
    TCP,
    UDP,
    ICMP,
    ICMPv6EchoRequest,
    ICMPv6EchoReply,
    DNS,
    DNSQR,
    DHCP,
)


# ============================================================
# ICMP TYPE
# ============================================================

def get_icmp_type(icmp_type):

    types = {
        0: "Echo Reply",
        3: "Destination Unreachable",
        5: "Redirect",
        8: "Echo Request",
        11: "Time Exceeded",
    }

    return types.get(
        icmp_type,
        "Unknown"
    )


# ============================================================
# DNS QUERY TYPE
# ============================================================

def get_dns_type(qtype):

    types = {
        1: "A",
        2: "NS",
        5: "CNAME",
        6: "SOA",
        12: "PTR",
        15: "MX",
        16: "TXT",
        28: "AAAA",
        33: "SRV",
        65: "HTTPS",
    }

    return types.get(
        qtype,
        str(qtype)
    )


# ============================================================
# UDP APPLICATION PROTOCOL DETECTION
# ============================================================

def identify_udp_protocol(packet):

    # --------------------------------------------------------
    # DNS
    # --------------------------------------------------------

    if DNS in packet:

        return "DNS"

    # --------------------------------------------------------
    # DHCP
    # --------------------------------------------------------

    if DHCP in packet:

        return "DHCP"

    # --------------------------------------------------------
    # UDP PORT BASED PROTOCOLS
    # --------------------------------------------------------

    if UDP in packet:

        udp = packet[UDP]

        ports = {
            udp.sport,
            udp.dport
        }

        # Multicast DNS
        if 5353 in ports:

            return "mDNS"

        # Link-Local Multicast Name Resolution
        if 5355 in ports:

            return "LLMNR"

    return "UDP"


# ============================================================
# DNS PARSER
# ============================================================

def parse_dns(
    packet,
    source_ip,
    destination_ip,
    timestamp
):

    if DNS not in packet:

        return None, None

    dns = packet[DNS]

    # ========================================================
    # DNS QUERY
    # ========================================================

    if dns.qr == 0:

        if DNSQR not in packet:

            return None, "Query"

        question = packet[DNSQR]

        try:

            domain = question.qname.decode(
                errors="ignore"
            ).rstrip(".")

        except Exception:

            domain = str(
                question.qname
            )

        query_type = get_dns_type(
            question.qtype
        )

        dns_data = {
            "timestamp": timestamp,
            "source_ip": source_ip,
            "dns_server": destination_ip,
            "domain": domain,
            "query_type": query_type
        }

        details = (
            f"Query {domain} "
            f"Type={query_type}"
        )

        return dns_data, details

    # ========================================================
    # DNS RESPONSE
    # ========================================================

    if dns.qr == 1:

        return None, "Response"

    return None, None


# ============================================================
# PARSE PACKET
# ============================================================

def parse_packet(packet):

    timestamp = datetime.now().isoformat(
        timespec="milliseconds"
    )

    # ========================================================
    # DEFAULT VALUES
    # ========================================================

    source_mac = None
    destination_mac = None

    source_ip = None
    destination_ip = None

    source_port = None
    destination_port = None

    protocol = "UNCLASSIFIED"

    details = None
    dns_data = None


    # ========================================================
    # ETHERNET
    # ========================================================

    if Ether in packet:

        ethernet = packet[Ether]

        source_mac = ethernet.src
        destination_mac = ethernet.dst


    # ========================================================
    # ARP
    # ========================================================

    if ARP in packet:

        arp = packet[ARP]

        operation_map = {
            1: "Who-has",
            2: "Is-at",
        }

        return {
            "timestamp": timestamp,

            "source_mac": arp.hwsrc,
            "destination_mac": arp.hwdst,

            "source_ip": arp.psrc,
            "destination_ip": arp.pdst,

            "protocol": "ARP",

            "source_port": None,
            "destination_port": None,

            "packet_size": len(packet),

            "dns": None,

            "details": operation_map.get(
                arp.op,
                f"ARP-{arp.op}"
            )
        }


    # ========================================================
    # IPv4
    # ========================================================

    if IP in packet:

        ip = packet[IP]

        source_ip = ip.src
        destination_ip = ip.dst


        # ====================================================
        # TCP
        # ====================================================

        if TCP in packet:

            tcp = packet[TCP]

            source_port = tcp.sport
            destination_port = tcp.dport

            return {
                "timestamp": timestamp,

                "source_mac": source_mac,
                "destination_mac": destination_mac,

                "source_ip": source_ip,
                "destination_ip": destination_ip,

                "protocol": "TCP",

                "source_port": source_port,
                "destination_port": destination_port,

                "packet_size": len(packet),

                "dns": None,

                "tcp_flags": str(tcp.flags),

                "details": f"Flags={tcp.flags}"
            }


        # ====================================================
        # UDP
        # ====================================================

        if UDP in packet:

            udp = packet[UDP]

            source_port = udp.sport
            destination_port = udp.dport

            protocol = identify_udp_protocol(
                packet
            )

            details = None

            # ------------------------------------------------
            # DNS
            # ------------------------------------------------

            if protocol == "DNS":

                dns_data, details = parse_dns(
                    packet,
                    source_ip,
                    destination_ip,
                    timestamp
                )

            # ------------------------------------------------
            # DHCP
            # ------------------------------------------------

            elif protocol == "DHCP":

                details = (
                    f"DHCP "
                    f"{source_ip}:{source_port} → "
                    f"{destination_ip}:{destination_port}"
                )

            # ------------------------------------------------
            # mDNS
            # ------------------------------------------------

            elif protocol == "mDNS":

                details = (
                    f"mDNS "
                    f"{source_ip}:{source_port} → "
                    f"{destination_ip}:{destination_port}"
                )

            # ------------------------------------------------
            # LLMNR
            # ------------------------------------------------

            elif protocol == "LLMNR":

                details = (
                    f"LLMNR "
                    f"{source_ip}:{source_port} → "
                    f"{destination_ip}:{destination_port}"
                )

            return {
                "timestamp": timestamp,

                "source_mac": source_mac,
                "destination_mac": destination_mac,

                "source_ip": source_ip,
                "destination_ip": destination_ip,

                "protocol": protocol,

                "source_port": source_port,
                "destination_port": destination_port,

                "packet_size": len(packet),

                "dns": dns_data,

                "details": details
            }


        # ====================================================
        # ICMP
        # ====================================================

        if ICMP in packet:

            icmp = packet[ICMP]

            details = (
                f"Type={icmp.type} "
                f"({get_icmp_type(icmp.type)}) "
                f"Code={icmp.code}"
            )

            return {
                "timestamp": timestamp,

                "source_mac": source_mac,
                "destination_mac": destination_mac,

                "source_ip": source_ip,
                "destination_ip": destination_ip,

                "protocol": "ICMP",

                "source_port": None,
                "destination_port": None,

                "packet_size": len(packet),

                "dns": None,

                "details": details
            }


        # ====================================================
        # IGMP
        # ====================================================

        if ip.proto == 2:

            return {
                "timestamp": timestamp,

                "source_mac": source_mac,
                "destination_mac": destination_mac,

                "source_ip": source_ip,
                "destination_ip": destination_ip,

                "protocol": "IGMP",

                "source_port": None,
                "destination_port": None,

                "packet_size": len(packet),

                "dns": None,

                "details": "IGMP"
            }


        # ====================================================
        # UNKNOWN IPv4 PROTOCOL
        # ====================================================

        return {
            "timestamp": timestamp,

            "source_mac": source_mac,
            "destination_mac": destination_mac,

            "source_ip": source_ip,
            "destination_ip": destination_ip,

            "protocol": "IPv4-UNKNOWN",

            "source_port": None,
            "destination_port": None,

            "packet_size": len(packet),

            "dns": None,

            "details": (
                f"IP Protocol={ip.proto}"
            )
        }


    # ========================================================
    # IPv6
    # ========================================================

    if IPv6 in packet:

        ipv6 = packet[IPv6]

        source_ip = ipv6.src
        destination_ip = ipv6.dst


        # ====================================================
        # ICMPv6 Echo Request
        # ====================================================

        if ICMPv6EchoRequest in packet:

            return {
                "timestamp": timestamp,

                "source_mac": source_mac,
                "destination_mac": destination_mac,

                "source_ip": source_ip,
                "destination_ip": destination_ip,

                "protocol": "ICMPv6",

                "source_port": None,
                "destination_port": None,

                "packet_size": len(packet),

                "dns": None,

                "details": "Echo Request"
            }


        # ====================================================
        # ICMPv6 Echo Reply
        # ====================================================

        if ICMPv6EchoReply in packet:

            return {
                "timestamp": timestamp,

                "source_mac": source_mac,
                "destination_mac": destination_mac,

                "source_ip": source_ip,
                "destination_ip": destination_ip,

                "protocol": "ICMPv6",

                "source_port": None,
                "destination_port": None,

                "packet_size": len(packet),

                "dns": None,

                "details": "Echo Reply"
            }


        # ====================================================
        # TCP over IPv6
        # ====================================================

        if TCP in packet:

            tcp = packet[TCP]

            return {
                "timestamp": timestamp,

                "source_mac": source_mac,
                "destination_mac": destination_mac,

                "source_ip": source_ip,
                "destination_ip": destination_ip,

                "protocol": "TCPv6",

                "source_port": tcp.sport,
                "destination_port": tcp.dport,

                "packet_size": len(packet),

                "dns": None,

                "tcp_flags": str(tcp.flags),

                "details": f"Flags={tcp.flags}"
            }


        # ====================================================
        # UDP over IPv6
        # ====================================================

        if UDP in packet:

            udp = packet[UDP]

            source_port = udp.sport
            destination_port = udp.dport

            protocol = identify_udp_protocol(
                packet
            )

            if protocol == "UDP":

                protocol = "UDPv6"

            return {
                "timestamp": timestamp,

                "source_mac": source_mac,
                "destination_mac": destination_mac,

                "source_ip": source_ip,
                "destination_ip": destination_ip,

                "protocol": protocol,

                "source_port": source_port,
                "destination_port": destination_port,

                "packet_size": len(packet),

                "dns": None,

                "details": None
            }


        # ====================================================
        # UNKNOWN IPv6
        # ====================================================

        return {
            "timestamp": timestamp,

            "source_mac": source_mac,
            "destination_mac": destination_mac,

            "source_ip": source_ip,
            "destination_ip": destination_ip,

            "protocol": "IPv6-UNKNOWN",

            "source_port": None,
            "destination_port": None,

            "packet_size": len(packet),

            "dns": None,

            "details": (
                f"Next Header={ipv6.nh}"
            )
        }


    # ========================================================
    # UNCLASSIFIED
    # ========================================================

    return {
        "timestamp": timestamp,

        "source_mac": source_mac,
        "destination_mac": destination_mac,

        "source_ip": None,
        "destination_ip": None,

        "protocol": "UNCLASSIFIED",

        "source_port": None,
        "destination_port": None,

        "packet_size": len(packet),

        "dns": None,

        "details": packet.summary()
    }
