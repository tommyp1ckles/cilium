// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

/* IPv6 PMTUD suite: tunnel mode. */

/* Tunnel device the encap path redirects to. Required with TUNNEL_MODE so
 * __encap_and_redirect_with_nodeid() has a target ifindex.
 */
#define ENCAP_IFINDEX		1

/* Compiles in the tunnel encap branch of ipv4_forward_to_destination(),
 * which runs after the PMTUD check. Worth testing because it is a common
 * deployment mode, and it splits the two cases apart: in-cluster pods are
 * sent to the tunnel (their size is governed by the east-west MTU, not
 * mtu_north_south), while external traffic must still get Frag Needed.
 */
#define TUNNEL_MODE		1

/* In-cluster pods are reached via the tunnel, so the non-PMTUD verdict is
 * a redirect to ENCAP_IFINDEX rather than CTX_ACT_OK. The cluster endpoint
 * check still asserts the packet is not ICMP, which separates this redirect
 * from the PMTUD redirect.
 */
#define PMTUD_FWD_STATUS	CTX_ACT_REDIRECT

#include "to_lxc_pmtud6.h"
