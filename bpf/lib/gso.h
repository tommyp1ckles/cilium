/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

#pragma once

#include "common.h"
#include "ipv6.h"
#include "l4.h"

static __always_inline __maybe_unused __u32
get_wire_len(struct __ctx_buff *ctx __maybe_unused, __u8 nexthdr __maybe_unused,
	     __u32 l3_len __maybe_unused, int l4_off __maybe_unused,
	     __u32 total_len)
{
	__u32 gso_size = ctx_gso_size(ctx);
	__u32 l4_len;

	if (!gso_size)
		return total_len;

	switch (nexthdr) {
	case IPPROTO_TCP:
		if (l4_load_tcp_hdrlen(ctx, l4_off, &l4_len) < 0)
			return total_len;
		break;
	case IPPROTO_UDP:
		l4_len = sizeof(struct udphdr);
		break;
	default:
		return total_len;
	}

	return l3_len + l4_len + gso_size;
}

static __always_inline __maybe_unused __u32
get_wire_len6(struct __ctx_buff *ctx, const struct ipv6hdr *ip6,
	      __u32 total_len)
{
	__u8 nexthdr = ip6->nexthdr;
	int hdrlen;

	if (!ctx_gso_size(ctx))
		return total_len;

	hdrlen = ipv6_hdrlen(ctx, &nexthdr);
	if (hdrlen < 0)
		return total_len;

	return get_wire_len(ctx, nexthdr, hdrlen, ETH_HLEN + hdrlen, total_len);
}
