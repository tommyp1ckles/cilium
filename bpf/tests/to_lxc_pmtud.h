/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

/* Generic test suite for the north-south PMTUD path in bpf_lxc
 * (CILIUM_CALL_PMTUD). Packets are sent from the pod into
 * cil_from_container. The PMTUD check runs after per-packet LB DNAT and
 * egress policy, and before CT creation and forwarding (encap, host fw).
 *
 * Included by to_lxc_pmtud*.c, each of which runs the suite under a
 * different datapath config. Before including, a wrapper may define:
 *
 *   LOCAL_CLUSTER_ID   cluster ID encoded into in-cluster pod identities.
 *                      Must match ASSIGN_CONFIG(__u32, cluster_id, ...).
 *   PMTUD_FWD_STATUS   expected verdict for traffic that is not answered
 *                      with PMTUD (e.g. CTX_ACT_REDIRECT in tunnel mode).
 */

#pragma once

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"
#include "scapy.h"

#define CLIENT_IP		v4_pod_one

#ifndef LOCAL_CLUSTER_ID
#define LOCAL_CLUSTER_ID	0
#endif

/* In-cluster pod identity. The cluster ID lives in the bits above the
 * 16 local identity bits, see extract_cluster_id_from_identity().
 */
#define REMOTE_POD_ID		((LOCAL_CLUSTER_ID << 16) | 1000)

#ifndef PMTUD_FWD_STATUS
#define PMTUD_FWD_STATUS	CTX_ACT_OK
#endif

/*
#define CLIENT_IP		v4_pod_one
#define CLIENT_PORT		__bpf_htons(55000)

#define EXT_IP			v4_ext_one
#define EXT_PORT		__bpf_htons(9090)

#define SVC_IP			v4_svc_one
#define SVC_PORT		tcp_svc_one
#define BACKEND_IP		v4_ext_two
#define BACKEND_PORT		__bpf_htons(8080)
*/

#include "lib/bpf_lxc.h"

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(bool, debug, true)
ASSIGN_CONFIG(union v4addr, endpoint_ipv4, { .be32 = CLIENT_IP })
ASSIGN_CONFIG(__u16, mtu_north_south, 1200)

#include "lib/ipcache.h"
#include "lib/lb.h"
#include "lib/policy.h"

const __u8 tc_lxc_ingress_north_south_pre[] = {
	SCAPY_BUF_BYTES(tc_lxc_ingress_north_south_pre)
};

const __u8 tc_lxc_ingress_north_south_post[] = {
	SCAPY_BUF_BYTES(tc_lxc_ingress_north_south_post)
};

const __u8 tc_lxc_ingress_north_south_cluster_endpoint_pre[] = {
	SCAPY_BUF_BYTES(tc_lxc_ingress_north_south_cluster_endpoint_pre)
};

/*static __always_inline void setup_maps(void)
{
	lb_v4_add_service(SVC_IP, SVC_PORT, IPPROTO_TCP, 1, 1);
	lb_v4_add_backend(SVC_IP, SVC_PORT, 1, 124, BACKEND_IP, BACKEND_PORT,
			  IPPROTO_TCP, 0);
	ipcache_v4_add_world_entry();
}*/

static __always_inline int check_status(const struct __ctx_buff *ctx, __u32 expected)
{
	void *data = (void *)(long)ctx_data(ctx);
	void *data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		return -1;

	return *(__u32 *)data == expected ? 0 : -1;
}

/* Oversized DF packet to an external destination: answered with ICMP Frag
 * Needed and redirected back into the pod.
 */
PKTGEN(PROG_TYPE, "to_lxc_pmtud_direct")
int to_lxc_pmtud_direct_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);
	scapy_push_data(&builder,
			tc_lxc_ingress_north_south_pre,
			sizeof(tc_lxc_ingress_north_south_pre));
	pktgen__finish(&builder);
	return TEST_PASS;
}

SETUP(PROG_TYPE, "to_lxc_pmtud_direct")
int to_lxc_pmtud_direct_setup(struct __ctx_buff *ctx)
{
	//setup_maps();
	policy_add_egress_allow_all_entry();
	return pod_send_packet(ctx);
}

/*
* Check that simple packet bound for external endpoint that
* exceeds north-south limit is redirected as PMTUD message
*/
CHECK(PROG_TYPE, "to_lxc_pmtud_direct")
int to_lxc_pmtud_direct_check(const struct __ctx_buff *ctx)
{
	test_init();

	if (check_status(ctx, CTX_ACT_REDIRECT))
		test_fatal("expected CTX_ACT_REDIRECT");

	ASSERT_CTX_BUF_OFF("to_lxc_pmtud_direct", "Ether", ctx, sizeof(__u32),
			   tc_lxc_ingress_north_south_post,
			   sizeof(tc_lxc_ingress_north_south_post));

	policy_delete_egress_all_entry();
	test_finish();
}

/* Oversized DF packet to a pod on another in-cluster node. */
PKTGEN(PROG_TYPE, "to_lxc_pmtud_cluster_endpoint")
int to_lxc_pmtud_cluster_endpoint_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);
	scapy_push_data(&builder,
			tc_lxc_ingress_north_south_cluster_endpoint_pre,
			sizeof(tc_lxc_ingress_north_south_cluster_endpoint_pre));
	pktgen__finish(&builder);
	return TEST_PASS;
}

SETUP(PROG_TYPE, "to_lxc_pmtud_cluster_endpoint")
int to_lxc_pmtud_cluster_endpoint_setup(struct __ctx_buff *ctx)
{
	/* Destination is a pod on another in-cluster node, so it is not
	 * external. REMOTE_POD_ID carries LOCAL_CLUSTER_ID.
	 */
	//ipcache_v4_add_entry(v4_node_two, 0, REMOTE_NODE_ID, 0, 0);
	ipcache_v4_add_entry(v4_pod_two, 0, REMOTE_POD_ID, v4_node_two, 0);
	policy_add_egress_allow_all_entry();
	return pod_send_packet(ctx);
}

/*
* Check that an oversized packet bound for an in-cluster endpoint is
* forwarded as-is and not answered with a PMTUD message
*/
CHECK(PROG_TYPE, "to_lxc_pmtud_cluster_endpoint")
int to_lxc_pmtud_cluster_endpoint_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	struct ethhdr *l2;
	struct iphdr *l3;

	test_init();

	if (check_status(ctx, PMTUD_FWD_STATUS))
		test_fatal("unexpected status, expected PMTUD_FWD_STATUS");

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	l2 = data + sizeof(__u32);
	if ((void *)l2 + sizeof(struct ethhdr) > data_end)
		test_fatal("l2 out of bounds");

	l3 = (void *)l2 + sizeof(struct ethhdr);
	if ((void *)l3 + sizeof(struct iphdr) > data_end)
		test_fatal("l3 out of bounds");

	if (l3->protocol == IPPROTO_ICMP)
		test_fatal("unexpected ICMP packet, PMTUD should not fire for in-cluster endpoint");

	policy_delete_egress_all_entry();
	test_finish();
}
