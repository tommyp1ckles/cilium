# Copyright Authors of Cilium
# SPDX-License-Identifier: Apache-2.0

from scapy.all import *

from pkt_defs_common import *

# cases:
# * Normal
# * To host
# * Svc lb

EAST_WEST_MTU = 9000
MTU_NORTH_SOUTH = 1200

# Matches ICMP4_MAX_SAMPLE_LEN in bpf/lib/icmp.h: on TC the quoted datagram
# is capped so the whole ICMP packet is at most 576 bytes (RFC 1812).
ICMP4_MAX_SAMPLE_LEN = 576 - 20 - 8

pmtud_data = b"\x00" * 1400

tc_lxc_ingress_north_south_pre = (
    Ether(src=mac_one, dst=mac_two) /
    IP(src=v4_pod_one, dst=v4_ext_one, flags="DF") /
    TCP(sport=tcp_src_one, dport=tcp_dst_one) /
    Raw(pmtud_data)
)

tc_lxc_ingress_north_south_post = (
    Ether(src=mac_two, dst=mac_one) /
    IP(src=v4_ext_one, dst=v4_pod_one, id=0) /
    ICMP(type="dest-unreach", code="fragmentation-needed", nexthopmtu=MTU_NORTH_SOUTH) /
    IPerror(bytes(tc_lxc_ingress_north_south_pre[IP])[:ICMP4_MAX_SAMPLE_LEN])
)

tc_lxc_ingress_north_south_cluster_endpoint_pre = (
    Ether(src=mac_one, dst=mac_two) /
    IP(src=v4_pod_one, dst=v4_pod_two, flags="DF") /
    TCP(sport=tcp_src_one, dport=tcp_dst_one) /
    Raw(pmtud_data)
)

# Pod-as-server UDP reply (e.g. a DNS response) to an external client.
# The CT entry is seeded from the client's query, so the reply hits CT_REPLY.
udp_pod_server_port = 53
udp_ext_client_port = 40000

tc_lxc_ingress_north_south_udp_reply_pre = (
    Ether(src=mac_one, dst=mac_two) /
    IP(src=v4_pod_one, dst=v4_ext_one, flags="DF") /
    UDP(sport=udp_pod_server_port, dport=udp_ext_client_port) /
    Raw(pmtud_data)
)

tc_lxc_ingress_north_south_udp_reply_post = (
    Ether(src=mac_two, dst=mac_one) /
    IP(src=v4_ext_one, dst=v4_pod_one, id=0) /
    ICMP(type="dest-unreach", code="fragmentation-needed", nexthopmtu=MTU_NORTH_SOUTH) /
    IPerror(bytes(tc_lxc_ingress_north_south_udp_reply_pre[IP])[:ICMP4_MAX_SAMPLE_LEN])
)

# IPv6 variants, used by to_lxc_pmtud6.h.
MTU_NORTH_SOUTH_IPV6 = 1280

# Matches ICMPV6_PACKET_MAX_SAMPLE_SIZE in bpf/lib/icmp6.h: the quoted
# datagram is capped so the whole ICMPv6 packet fits in IPV6_MIN_MTU.
ICMPV6_MAX_SAMPLE_LEN = 1280 - 40 - 8

tc_lxc_ingress_north_south6_pre = (
    Ether(src=mac_one, dst=mac_two) /
    IPv6(src=v6_pod_one, dst=v6_ext_node_one) /
    TCP(sport=tcp_src_one, dport=tcp_dst_one) /
    Raw(pmtud_data)
)

tc_lxc_ingress_north_south6_post = (
    Ether(src=mac_two, dst=mac_one) /
    IPv6(src=v6_ext_node_one, dst=v6_pod_one, hlim=64) /
    ICMPv6PacketTooBig(mtu=MTU_NORTH_SOUTH_IPV6) /
    Raw(bytes(tc_lxc_ingress_north_south6_pre[IPv6])[:ICMPV6_MAX_SAMPLE_LEN])
)

tc_lxc_ingress_north_south6_cluster_endpoint_pre = (
    Ether(src=mac_one, dst=mac_two) /
    IPv6(src=v6_pod_one, dst=v6_pod_two) /
    TCP(sport=tcp_src_one, dport=tcp_dst_one) /
    Raw(pmtud_data)
)
