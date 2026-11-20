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
