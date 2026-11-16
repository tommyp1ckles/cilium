// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package builder

import (
	"github.com/cilium/cilium/cilium-cli/connectivity/check"
	"github.com/cilium/cilium/cilium-cli/connectivity/tests"
	"github.com/cilium/cilium/cilium-cli/utils/features"
)

type mtuNorthSouthHost struct{}

func (t mtuNorthSouthHost) build(ct *check.ConnectivityTest, _ map[string]string) {
	newTest("mtu-north-south-host", ct).
		WithMultiNodeOnly().
		WithFeatureRequirements(
			features.RequireEnabled(features.NorthSouthMTU),
			features.RequireEnabled(features.IPv4),
		).
		WithScenarios(
			tests.HostNetNSToWorldNorthSouthMTU(),
			tests.HostNetNSToPodEastWestMTU(),
		)
}
