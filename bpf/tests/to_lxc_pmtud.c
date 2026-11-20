// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

/* PMTUD suite: native routing, per-packet LB enabled (socket-LB off).
 *
 * Nothing is overridden. This is the baseline the other variants are
 * compared against:
 * - TUNNEL_MODE unset: in-cluster traffic is passed to the stack
 *   (CTX_ACT_OK), so PMTUD_FWD_STATUS keeps its default.
 * - socket_lb.enable_full unset: ENABLE_PER_PACKET_LB is true, so packets
 *   go through __per_packet_lb_svc_xlate_4 before the CT lookup.
 * - cluster_id unset (0): in-cluster pod identities carry cluster ID 0.
 */

#include "to_lxc_pmtud.h"

/* Must match udp_pod_server_port / udp_ext_client_port in
 * to_lxc_pmtud_pkt_defs.py.
 */
#define UDP_POD_SERVER_PORT	__bpf_htons(53)
#define UDP_EXT_CLIENT_PORT	__bpf_htons(40000)

const __u8 tc_lxc_ingress_north_south_udp_reply_pre[] = {
	SCAPY_BUF_BYTES(tc_lxc_ingress_north_south_udp_reply_pre)
};

const __u8 tc_lxc_ingress_north_south_udp_reply_post[] = {
	SCAPY_BUF_BYTES(tc_lxc_ingress_north_south_udp_reply_post)
};

/* CT entry created on ingress for the external client's query
 * (v4_ext_one:40000 -> v4_pod_one:53). Ingress entries are keyed with the
 * pod as saddr and the remote port as sport, see ct_is_reply4().
 */
static __always_inline struct ipv4_ct_tuple udp_reply_ct_tuple(void)
{
	struct ipv4_ct_tuple tuple = {
		.nexthdr = IPPROTO_UDP,
		.saddr = v4_pod_one,
		.daddr = v4_ext_one,
		.sport = UDP_EXT_CLIENT_PORT,
		.dport = UDP_POD_SERVER_PORT,
		.flags = TUPLE_F_IN,
	};

	return tuple;
}

/* Oversized DF UDP reply from a pod-hosted server to an external client
 * (e.g. a large DNS response): answered with ICMP Frag Needed.
 */
PKTGEN(PROG_TYPE, "to_lxc_pmtud_udp_reply")
int to_lxc_pmtud_udp_reply_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);
	scapy_push_data(&builder,
			tc_lxc_ingress_north_south_udp_reply_pre,
			sizeof(tc_lxc_ingress_north_south_udp_reply_pre));
	pktgen__finish(&builder);
	return TEST_PASS;
}

SETUP(PROG_TYPE, "to_lxc_pmtud_udp_reply")
int to_lxc_pmtud_udp_reply_setup(struct __ctx_buff *ctx)
{
	struct ipv4_ct_tuple tuple = udp_reply_ct_tuple();
	struct ct_state state = {
		.src_sec_id = WORLD_ID,
	};

	ct_create4(get_ct_map4(&tuple), NULL, &tuple, ctx, CT_INGRESS,
		   &state, NULL);
	if (!map_lookup_elem(get_ct_map4(&tuple), &tuple))
		return TEST_ERROR;

	/* No egress policy entry on purpose: if the packet were not
	 * classified as CT_REPLY it would be dropped by egress policy
	 * instead of being answered with PMTUD.
	 */
	return pod_send_packet(ctx);
}

/*
 * Check that a reply bound for an external endpoint that exceeds the
 * north-south limit is redirected back to the pod as a PMTUD message.
 */
CHECK(PROG_TYPE, "to_lxc_pmtud_udp_reply")
int to_lxc_pmtud_udp_reply_check(const struct __ctx_buff *ctx)
{
	struct ipv4_ct_tuple tuple = udp_reply_ct_tuple();

	test_init();

	if (check_status(ctx, CTX_ACT_REDIRECT))
		test_fatal("expected CTX_ACT_REDIRECT");

	ASSERT_CTX_BUF_OFF("to_lxc_pmtud_udp_reply", "Ether", ctx, sizeof(__u32),
			   tc_lxc_ingress_north_south_udp_reply_post,
			   sizeof(tc_lxc_ingress_north_south_udp_reply_post));

	map_delete_elem(get_ct_map4(&tuple), &tuple);
	test_finish();
}
