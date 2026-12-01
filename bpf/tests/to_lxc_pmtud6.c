// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

/* IPv6 PMTUD suite: native routing, per-packet LB enabled (socket-LB off).
 *
 * Nothing is overridden. This is the baseline the other variants are
 * compared against:
 * - TUNNEL_MODE unset: in-cluster traffic is passed to the stack
 *   (CTX_ACT_OK), so PMTUD_FWD_STATUS keeps its default.
 * - socket_lb.enable_full unset: ENABLE_PER_PACKET_LB is true, so packets
 *   go through __per_packet_lb_svc_xlate_6 before the CT lookup.
 * - cluster_id unset (0): in-cluster pod identities carry cluster ID 0.
 */

#include "to_lxc_pmtud6.h"
