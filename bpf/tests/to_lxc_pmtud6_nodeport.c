// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

/* IPv6 PMTUD suite: nodeport (KPR). */

#include "to_lxc_pmtud6.h"

/* Turns on NODEPORT_ENABLED. In per-packet LB this adds the wildcard
 * service lookup for misses, and in handle_ipv4_from_lxc it restores the
 * nodeport NAT info into ct_state_new before the PMTUD check. Worth testing
 * because these extra lookups and CB/AUX reads sit on the path to PMTUD and
 * must not change the verdict for a plain external or in-cluster packet.
 */
ASSIGN_CONFIG(bool, enable_nodeport, true)
