// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

/* IPv6 PMTUD suite: full socket-LB. */

#include "to_lxc_pmtud6.h"

/* With full socket-LB, service translation happens in bpf_sock and
 * ENABLE_PER_PACKET_LB evaluates to false. __tail_handle_ipv4() then calls
 * tail_ipv4_ct_egress() directly, skipping __per_packet_lb_svc_xlate_6 and
 * the lb4_ctx_restore_state() in handle_ipv4_from_lxc. Worth testing
 * because this is the default in KPR setups, and PMTUD must not depend on
 * state that only the per-packet LB path sets.
 */
ASSIGN_CONFIG(struct socket_lb_config, socket_lb, { .enable_full = true })
