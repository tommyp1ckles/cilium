/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

#pragma once

#include "icmp.h"
#include "ipv6.h"
#include "gso.h"

DECLARE_CONFIG(__u16, mtu_north_south,
		"MTU configured to be used for north-south enforcement via next-hop PMTUD")

static __always_inline bool icmp4_is_error(__u8 type)
{
	switch (type) {
	case ICMP_DEST_UNREACH:
	case ICMP_SOURCE_QUENCH:
	case ICMP_REDIRECT:
	case ICMP_TIME_EXCEEDED:
	case ICMP_PARAMETERPROB:
		return true;
	default:
		return false;
	}
}

/* Per RFC 1191, a datagram with DF set that exceeds the next-hop MTU is dropped
 * and answered with an ICMP Fragmentation Needed. RFC 1812 states that no
 * ICMP error is sent for ICMP errors, non-initial fragments, or non-unicast
 * destinations.
 * GSO packets are measured per segment as they hit the wire.
 * Packets that do not set don't fragment = 1 always return false.
 */
static __always_inline bool
external_ipv4_needs_frag(struct __ctx_buff *ctx, const struct iphdr *ip4, int l4_off)
{
	__u32 wire_len = bpf_ntohs(ip4->tot_len);
	__u8 type;

	if (!(ip4->frag_off & bpf_htons(IP_DF)))
		return false;

	if (!ipfrag_has_l4_header(ipfrag_encode_ipv4(ip4)))
		return false;

	wire_len = get_wire_len(ctx, ip4->protocol, ipv4_hdrlen(ip4),
		ETH_HLEN + ipv4_hdrlen(ip4), bpf_ntohs(ip4->tot_len));

	if (!CONFIG(mtu_north_south) || wire_len <= CONFIG(mtu_north_south))
		return false;

	if (ip4->protocol == IPPROTO_ICMP) {
		if (icmp_load_type(ctx, l4_off, &type) < 0)
			return false;
		if (icmp4_is_error(type))
			return false;
	}

	return true;
}

static __always_inline bool icmp6_is_error(__u8 type)
{
	switch (type) {
	case ICMPV6_DEST_UNREACH:
	case ICMPV6_PKT_TOOBIG:
	case ICMPV6_TIME_EXCEED:
	case ICMPV6_PARAMPROB:
		return true;
	default:
		return false;
	}
}

/* Linux TCP ignores Packet Too Big below IPV6_MIN_MTU (RFC 8200 5). */
static __always_inline __u32 pmtud_mtu6(void)
{
	__u32 mtu = CONFIG(mtu_north_south);

	return mtu < IPV6_MIN_MTU ? IPV6_MIN_MTU : mtu;
}

/* IPv6 equivalent to external_ipv4_needs_frag.
 */
static __always_inline bool
external_ipv6_too_big(struct __ctx_buff *ctx, const struct ipv6hdr *ip6, int l4_off)
{
	__u32 wire_len;
	__u8 type;

	fraginfo_t fraginfo = ipv6_get_fraginfo(ctx, ip6);

	if (fraginfo < 0 || !ipfrag_has_l4_header(fraginfo))
		return false;

	wire_len = get_wire_len6(ctx, ip6, bpf_ntohs(ip6->payload_len) +
				 sizeof(struct ipv6hdr));

	if (!CONFIG(mtu_north_south) || wire_len <= pmtud_mtu6())
		return false;

	if (ip6->nexthdr == IPPROTO_ICMPV6) {
		if (icmp6_load_type(ctx, l4_off, &type) < 0)
			return false;
		if (icmp6_is_error(type))
			return false;
	}

	return true;
}

static __always_inline int pmtud_gen_reply(struct __ctx_buff *ctx __maybe_unused,
					   __be16 proto)
{
	switch (proto) {
	case bpf_htons(ETH_P_IP):
		if (!CONFIG(enable_ipv4))
			return DROP_UNKNOWN_L3;
		return generate_icmp4_reply(ctx, ICMP_DEST_UNREACH, ICMP_FRAG_NEEDED,
					    bpf_htons(CONFIG(mtu_north_south)));
#ifdef ENABLE_IPV6
	case bpf_htons(ETH_P_IPV6):
		return generate_icmp6_reply(ctx, ICMPV6_PKT_TOOBIG, 0,
					    bpf_htonl(pmtud_mtu6()));
#endif /* ENABLE_IPV6 */
	default:
		return DROP_UNKNOWN_L3;
	}
}

static __always_inline __u32 pmtud_seclabel(__be16 proto __maybe_unused)
{
#ifdef ENABLE_IPV6
	if (proto == bpf_htons(ETH_P_IPV6))
		return SECLABEL_IPV6;
#endif /* ENABLE_IPV6 */
	return CONFIG(enable_ipv4) ? SECLABEL_IPV4 : UNKNOWN_ID;
}

/* Called from lxc ingress path when packet exceeds north-south mtu size.
 * Rewrites packet into ICMP unreachable: frag-needed packet with MTU size
 * specified as the configured north-south value.
 */
__declare_tail(CILIUM_CALL_PMTUD)
int tail_reply_pmtud(struct __ctx_buff *ctx)
{
	__be16 proto = 0;

	/* We redirect the packet directly back into the container source netns.
	 * This let's the container ingress ip receive path process the PMTUD message
	 * correctly
	 */
	if (validate_ethertype(ctx, &proto) && !pmtud_gen_reply(ctx, proto))
		return redirect_self(ctx);

	return send_drop_notify_error(ctx, pmtud_seclabel(proto), DROP_FRAG_NEEDED,
				      METRIC_EGRESS);
}

/* Called from netdev egress path when packet exceeds north-south mtu size.
 * Packet is redirected to itself on ingress path such that host namespace
 * ip layer processes it with ipv4_update_pmtu. 
 * Rewrites packet into ICMP unreachable: frag-needed packet with MTU size
 * specified as the configured NS value
 */
__declare_tail(CILIUM_CALL_PMTUD_NETDEV)
int tail_reply_pmtud_netdev(struct __ctx_buff *ctx)
{
	__be16 proto = 0;

	if (validate_ethertype(ctx, &proto) && !pmtud_gen_reply(ctx, proto))
		return ctx_redirect(ctx, ctx->ifindex, BPF_F_INGRESS);

	return send_drop_notify_error(ctx, pmtud_seclabel(proto), DROP_FRAG_NEEDED,
				      METRIC_EGRESS);
}
