/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

/* IPv6 version of to_lxc_pmtud.h: tests the north-south PMTUD path in
 * bpf_lxc (CILIUM_CALL_PMTUD). Packets are sent from the pod into
 * cil_from_container. The PMTUD check runs after per-packet LB DNAT and
 * egress policy, and before CT creation and forwarding (encap, host fw).
 *
 * Included by to_lxc_pmtud6*.c, each of which runs the suite under a
 * different datapath config. Before including, a wrapper may define:
 *
 *   LOCAL_CLUSTER_ID   cluster ID encoded into in-cluster pod identities.
 *                      Must match ASSIGN_CONFIG(__u32, cluster_id, ...).
 *   PMTUD_FWD_STATUS   expected verdict for traffic that is not answered
 *                      with PMTUD (e.g. CTX_ACT_REDIRECT in tunnel mode).
 *   MTU_NORTH_SOUTH_CFG  configured mtu_north_south. Values below
 *                      IPV6_MIN_MTU are floored to it, so expectations
 *                      are unchanged.
 */

#pragma once

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"
#include "scapy.h"

#define ENABLE_IPV6		1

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

/* GSO size seen by external_ipv6_too_big(). Tests that set it must reset it to
 * 0 in their CHECK so it doesn't leak into later tests.
 */
__u32 mock_gso_size;

#define ctx_gso_size mock_ctx_gso_size
static __always_inline __u32
mock_ctx_gso_size(const struct __sk_buff *ctx __maybe_unused)
{
	return mock_gso_size;
}

#include "lib/bpf_lxc.h"

ASSIGN_CONFIG(bool, enable_ipv6, true)
ASSIGN_CONFIG(bool, debug, true)
ASSIGN_CONFIG(union v6addr, endpoint_ipv6, { .addr = v6_pod_one_addr })
#ifndef MTU_NORTH_SOUTH_CFG
/* IPV6_MIN_MTU, must match MTU_NORTH_SOUTH_IPV6 in the scapy defs. */
#define MTU_NORTH_SOUTH_CFG	1280
#endif
ASSIGN_CONFIG(__u16, mtu_north_south, MTU_NORTH_SOUTH_CFG)

#include "lib/ipcache.h"
#include "lib/lb.h"
#include "lib/policy.h"

const __u8 tc_lxc_ingress_north_south6_pre[] = {
	SCAPY_BUF_BYTES(tc_lxc_ingress_north_south6_pre)
};

const __u8 tc_lxc_ingress_north_south6_post[] = {
	SCAPY_BUF_BYTES(tc_lxc_ingress_north_south6_post)
};

const __u8 tc_lxc_ingress_north_south6_cluster_endpoint_pre[] = {
	SCAPY_BUF_BYTES(tc_lxc_ingress_north_south6_cluster_endpoint_pre)
};

static __always_inline int check_status(const struct __ctx_buff *ctx, __u32 expected)
{
	void *data = (void *)(long)ctx_data(ctx);
	void *data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		return -1;

	return *(__u32 *)data == expected ? 0 : -1;
}

/* Returns 0 if the packet after the status code is IPv6 and not ICMPv6. */
static __always_inline int check_not_icmp6(const struct __ctx_buff *ctx)
{
	void *data = (void *)(long)ctx_data(ctx);
	void *data_end = (void *)(long)ctx->data_end;
	struct ethhdr *l2;
	struct ipv6hdr *l3;

	l2 = data + sizeof(__u32);
	if ((void *)l2 + sizeof(struct ethhdr) > data_end)
		return -1;

	l3 = (void *)l2 + sizeof(struct ethhdr);
	if ((void *)l3 + sizeof(struct ipv6hdr) > data_end)
		return -1;

	return l3->nexthdr == IPPROTO_ICMPV6 ? -1 : 0;
}

/* Oversized packet to an external destination: answered with ICMPv6
 * Packet Too Big and redirected back into the pod.
 */
PKTGEN(PROG_TYPE, "to_lxc_pmtud6_direct")
int to_lxc_pmtud6_direct_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);
	scapy_push_data(&builder,
			tc_lxc_ingress_north_south6_pre,
			sizeof(tc_lxc_ingress_north_south6_pre));
	pktgen__finish(&builder);
	return TEST_PASS;
}

SETUP(PROG_TYPE, "to_lxc_pmtud6_direct")
int to_lxc_pmtud6_direct_setup(struct __ctx_buff *ctx)
{
	policy_add_egress_allow_all_entry();
	return pod_send_packet(ctx);
}

CHECK(PROG_TYPE, "to_lxc_pmtud6_direct")
int to_lxc_pmtud6_direct_check(const struct __ctx_buff *ctx)
{
	test_init();

	if (check_status(ctx, CTX_ACT_REDIRECT))
		test_fatal("expected CTX_ACT_REDIRECT");

	ASSERT_CTX_BUF_OFF("to_lxc_pmtud6_direct", "Ether", ctx, sizeof(__u32),
			   tc_lxc_ingress_north_south6_post,
			   sizeof(tc_lxc_ingress_north_south6_post));

	policy_delete_egress_all_entry();
	test_finish();
}

/* Oversized packet to a pod on another in-cluster node: forwarded as-is,
 * not answered with PMTUD.
 */
PKTGEN(PROG_TYPE, "to_lxc_pmtud6_cluster_endpoint")
int to_lxc_pmtud6_cluster_endpoint_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);
	scapy_push_data(&builder,
			tc_lxc_ingress_north_south6_cluster_endpoint_pre,
			sizeof(tc_lxc_ingress_north_south6_cluster_endpoint_pre));
	pktgen__finish(&builder);
	return TEST_PASS;
}

SETUP(PROG_TYPE, "to_lxc_pmtud6_cluster_endpoint")
int to_lxc_pmtud6_cluster_endpoint_setup(struct __ctx_buff *ctx)
{
	/* Destination is a pod on another in-cluster node, so it is not
	 * external. REMOTE_POD_ID carries LOCAL_CLUSTER_ID.
	 */
	ipcache_v6_add_entry((const union v6addr *)v6_pod_two, 0, REMOTE_POD_ID,
			     v4_node_two, 0);
	policy_add_egress_allow_all_entry();
	return pod_send_packet(ctx);
}

CHECK(PROG_TYPE, "to_lxc_pmtud6_cluster_endpoint")
int to_lxc_pmtud6_cluster_endpoint_check(const struct __ctx_buff *ctx)
{
	test_init();

	if (check_status(ctx, PMTUD_FWD_STATUS))
		test_fatal("unexpected status, expected PMTUD_FWD_STATUS");

	if (check_not_icmp6(ctx))
		test_fatal("unexpected ICMPv6 packet, PMTUD should not fire for in-cluster endpoint");

	policy_delete_egress_all_entry();
	test_finish();
}

/* GSO packet to an external destination. The packet is larger than
 * mtu_north_south, but each segment (L3 + L4 hdr + gso_size) fits, so it
 * must be forwarded and not answered with PMTUD.
 */
PKTGEN(PROG_TYPE, "to_lxc_pmtud6_gso_fits")
int to_lxc_pmtud6_gso_fits_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);
	scapy_push_data(&builder,
			tc_lxc_ingress_north_south6_pre,
			sizeof(tc_lxc_ingress_north_south6_pre));
	pktgen__finish(&builder);
	return TEST_PASS;
}

SETUP(PROG_TYPE, "to_lxc_pmtud6_gso_fits")
int to_lxc_pmtud6_gso_fits_setup(struct __ctx_buff *ctx)
{
	/* 40 (IPv6) + 20 (TCP) + 1000 = 1060 <= 1280 */
	mock_gso_size = 1000;
	policy_add_egress_allow_all_entry();
	return pod_send_packet(ctx);
}

CHECK(PROG_TYPE, "to_lxc_pmtud6_gso_fits")
int to_lxc_pmtud6_gso_fits_check(const struct __ctx_buff *ctx)
{
	test_init();

	/* Don't leak the GSO size into the subsequent tests. */
	mock_gso_size = 0;

	if (check_status(ctx, CTX_ACT_OK))
		test_fatal("expected CTX_ACT_OK");

	if (check_not_icmp6(ctx))
		test_fatal("unexpected ICMPv6 packet, GSO segments fit mtu_north_south");

	policy_delete_egress_all_entry();
	test_finish();
}

/* GSO packet to an external destination where each segment exceeds
 * mtu_north_south: answered with Packet Too Big, same as a non-GSO packet.
 */
PKTGEN(PROG_TYPE, "to_lxc_pmtud6_gso_too_big")
int to_lxc_pmtud6_gso_too_big_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);
	scapy_push_data(&builder,
			tc_lxc_ingress_north_south6_pre,
			sizeof(tc_lxc_ingress_north_south6_pre));
	pktgen__finish(&builder);
	return TEST_PASS;
}

SETUP(PROG_TYPE, "to_lxc_pmtud6_gso_too_big")
int to_lxc_pmtud6_gso_too_big_setup(struct __ctx_buff *ctx)
{
	/* 40 (IPv6) + 20 (TCP) + 1300 = 1360 > 1280 */
	mock_gso_size = 1300;
	policy_add_egress_allow_all_entry();
	return pod_send_packet(ctx);
}

CHECK(PROG_TYPE, "to_lxc_pmtud6_gso_too_big")
int to_lxc_pmtud6_gso_too_big_check(const struct __ctx_buff *ctx)
{
	test_init();

	/* Don't leak the GSO size into the subsequent tests. */
	mock_gso_size = 0;

	if (check_status(ctx, CTX_ACT_REDIRECT))
		test_fatal("expected CTX_ACT_REDIRECT");

	ASSERT_CTX_BUF_OFF("to_lxc_pmtud6_gso_too_big", "Ether", ctx, sizeof(__u32),
			   tc_lxc_ingress_north_south6_post,
			   sizeof(tc_lxc_ingress_north_south6_post));

	policy_delete_egress_all_entry();
	test_finish();
}
