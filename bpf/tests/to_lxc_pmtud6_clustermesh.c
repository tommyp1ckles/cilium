// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

/* IPv6 PMTUD suite: non-zero local cluster ID (clustermesh). */

/* Encoded into REMOTE_POD_ID by the suite, so the in-cluster pod identity
 * is (1 << 16) | 1000. Must match the cluster_id config below.
 */
#define LOCAL_CLUSTER_ID	1

#include "to_lxc_pmtud6.h"

/* endpoint_is_external() treats a pod identity as external if its encoded
 * cluster ID differs from CONFIG(cluster_id). Worth testing because with
 * the default of 0 that comparison is trivially true for small identities.
 * Here a pod in our own cluster must still skip PMTUD, so a bug in the
 * cluster ID check would show up as an unexpected Frag Needed.
 */
ASSIGN_CONFIG(__u32, cluster_id, LOCAL_CLUSTER_ID)
