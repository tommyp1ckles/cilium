// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package tests

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/cilium/cilium/cilium-cli/connectivity/check"
	"github.com/cilium/cilium/cilium-cli/utils/features"
)

var routeMTURegex = regexp.MustCompile(`\bmtu (\d+)`)

// minNorthSouthMTUGap is the minimum number of bytes that the north-south MTU
// must be below the pod's device MTU for the test to be meaningful.
const minNorthSouthMTUGap = 100

// PodToWorldNorthSouthMTU checks that traffic leaving the cluster is subject to
// the configured north-south MTU: an oversized DF packet towards ExternalIPv4
// must cause the pod's kernel to cache the north-south MTU for that route.
func PodToWorldNorthSouthMTU() check.Scenario {
	return &podToWorldNorthSouthMTU{
		ScenarioBase: check.NewScenarioBase(),
	}
}

type podToWorldNorthSouthMTU struct {
	check.ScenarioBase
}

func (s *podToWorldNorthSouthMTU) Name() string {
	return "pod-to-world-ns-mtu"
}

func (s *podToWorldNorthSouthMTU) Run(ctx context.Context, t *check.Test) {
	ct := t.Context()
	nsMTU := northSouthMTU(t)
	ip := ct.Params().ExternalIPv4
	ep := check.HTTPEndpoint(ipToName(ip), ipToURL(ip))

	var i int
	for _, client := range ct.ClientPods() {
		podMTU := podRouteMTU(ctx, t, client, features.IPFamilyV4)
		if podMTU-nsMTU < minNorthSouthMTUGap {
			t.Logf("Skipping pod %s: N/S MTU gap %d < required %d (podMTU=%d nsMTU=%d)",
				client.Name(), podMTU-nsMTU, minNorthSouthMTUGap, podMTU, nsMTU)
			continue
		}

		t.NewAction(s, fmt.Sprintf("%s-%d", ep.Name(), i), &client, ep, features.IPFamilyV4).Run(func(a *check.Action) {
			a.ExecInPod(ctx, a.CurlCommand(ep))

			// POST a body larger than the N/S MTU so that outbound TCP segments
			// exceed the threshold. The BPF datapath replies with ICMP
			// frag-needed(nsMTU); tcp_v4_err then calls ip_rt_update_pmtu which
			// writes the fnhe. Raw ICMP ping does NOT work here: on Linux 6.8+,
			// ip_rt_frag_needed (the raw-socket ICMP path) is a no-op and does not
			// update the route cache.
			triggerCmd := []string{"/bin/sh", "-c",
				fmt.Sprintf("dd if=/dev/zero bs=%d count=1 2>/dev/null | "+
					"curl -k -X POST --data-binary @- -s --max-time 5 https://%s/ 2>&1 || true",
					nsMTU+100, ip)}
			a.Debugf("Running TCP PMTUD trigger: %s", strings.Join(triggerCmd, " "))
			if _, err := client.K8sClient.ExecInPod(ctx, client.Pod.Namespace, client.Pod.Name, "", triggerCmd); err != nil {
				a.Debugf("TCP PMTUD trigger to %s failed (server may reject POST): %s", ip, err)
			}

			mtu, ok := routeGetMTU(ctx, a, client, ip)
			if !ok {
				a.Fatalf("No cached PMTU in route to %s, expected mtu %d", ip, nsMTU)
			}
			if mtu != nsMTU {
				a.Fatalf("Cached PMTU to %s is %d, expected north-south MTU %d", ip, mtu, nsMTU)
			}
		})
		i++
	}
}

// PodToPodEastWestMTU checks that in-cluster pod-to-pod traffic across nodes
// is not limited by the north-south MTU.
func PodToPodEastWestMTU() check.Scenario {
	return &podToPodEastWestMTU{
		ScenarioBase: check.NewScenarioBase(),
	}
}

type podToPodEastWestMTU struct {
	check.ScenarioBase
}

func (s *podToPodEastWestMTU) Name() string {
	return "pod-to-pod-ew-mtu"
}

func (s *podToPodEastWestMTU) Run(ctx context.Context, t *check.Test) {
	ct := t.Context()
	nsMTU := northSouthMTU(t)

	var i int
	for _, client := range ct.ClientPods() {
		var echo check.Pod
		var found bool
		for _, pod := range ct.EchoPods() {
			if pod.Pod.Status.HostIP != client.Pod.Status.HostIP {
				echo, found = pod, true
				break
			}
		}
		if !found {
			t.Fatalf("No echo pod found on a different node than client %s", client.Name())
		}

		podMTU := podRouteMTU(ctx, t, client, features.IPFamilyV4)
		if podMTU-nsMTU < minNorthSouthMTUGap {
			t.Logf("Skipping pod %s: N/S MTU gap %d < required %d (podMTU=%d nsMTU=%d)",
				client.Name(), podMTU-nsMTU, minNorthSouthMTUGap, podMTU, nsMTU)
			continue
		}

		t.NewAction(s, fmt.Sprintf("%s-%d", echo.Name(), i), &client, echo, features.IPFamilyV4).Run(func(a *check.Action) {
			a.ExecInPod(ctx, a.CurlCommand(echo))

			// Send a full-size DF ping that exceeds the N/S MTU. This must
			// succeed because east-west traffic is not subject to N/S enforcement.
			a.ExecInPod(ctx, ct.PingCommand(echo, features.IPFamilyV4,
				"-M", "do",
				"-s", strconv.Itoa(podMTU-HdrSizeIPv4-HdrSizeICMPEcho),
			))

			// Verify the east-west route does not have a cached MTU at or below
			// the N/S threshold (which would mean N/S enforcement leaked in).
			echoIP := echo.Address(features.IPFamilyV4)
			if mtu, ok := routeGetMTU(ctx, a, client, echoIP); ok && mtu <= nsMTU {
				a.Fatalf("Route to in-cluster pod %s has mtu %d, must exceed north-south MTU %d", echoIP, mtu, nsMTU)
			}
		})
		i++
	}
}

// HostNetNSToWorldNorthSouthMTU checks that traffic leaving the cluster from the
// host network namespace is subject to the configured north-south MTU.
func HostNetNSToWorldNorthSouthMTU() check.Scenario {
	return &hostNetNSToWorldNorthSouthMTU{
		ScenarioBase: check.NewScenarioBase(),
	}
}

type hostNetNSToWorldNorthSouthMTU struct {
	check.ScenarioBase
}

func (s *hostNetNSToWorldNorthSouthMTU) Name() string {
	return "host-netns-to-world-ns-mtu"
}

func (s *hostNetNSToWorldNorthSouthMTU) Run(ctx context.Context, t *check.Test) {
	ct := t.Context()
	nsMTU := northSouthMTU(t)
	ip := ct.Params().ExternalIPv4
	ep := check.HTTPEndpoint(ipToName(ip), ipToURL(ip))

	var i int
	for _, src := range ct.HostNetNSPodsByNode() {
		if src.Outside {
			continue
		}

		nodeMTU := podRouteMTU(ctx, t, src, features.IPFamilyV4)
		if nodeMTU-nsMTU < minNorthSouthMTUGap {
			t.Logf("Skipping node %s: N/S MTU gap %d < required %d (nodeMTU=%d nsMTU=%d)",
				src.Name(), nodeMTU-nsMTU, minNorthSouthMTUGap, nodeMTU, nsMTU)
			continue
		}

		t.NewAction(s, fmt.Sprintf("%s-%d", ep.Name(), i), &src, ep, features.IPFamilyV4).Run(func(a *check.Action) {
			// Host netns pods do not get the external target CA injected
			// (only client pods do), so skip TLS verification.
			a.ExecInPod(ctx, a.CurlCommand(ep, "-k"))

			triggerCmd := []string{"/bin/sh", "-c",
				fmt.Sprintf("dd if=/dev/zero bs=%d count=1 2>/dev/null | "+
					"curl -k -X POST --data-binary @- -s --max-time 5 https://%s/ 2>&1 || true",
					nsMTU+100, ip)}
			a.Debugf("Running TCP PMTUD trigger: %s", strings.Join(triggerCmd, " "))
			if _, err := src.K8sClient.ExecInPod(ctx, src.Pod.Namespace, src.Pod.Name, "", triggerCmd); err != nil {
				a.Debugf("TCP PMTUD trigger to %s failed (server may reject POST): %s", ip, err)
			}

			mtu, ok := routeGetMTU(ctx, a, src, ip)
			if !ok {
				a.Fatalf("No cached PMTU in route to %s, expected mtu %d", ip, nsMTU)
			}
			if mtu != nsMTU {
				a.Fatalf("Cached PMTU to %s is %d, expected north-south MTU %d", ip, mtu, nsMTU)
			}
		})
		i++
	}
}

// HostNetNSToPodEastWestMTU checks that in-cluster pod traffic from the host
// network namespace is not limited by the north-south MTU.
func HostNetNSToPodEastWestMTU() check.Scenario {
	return &hostNetNSToPodEastWestMTU{
		ScenarioBase: check.NewScenarioBase(),
	}
}

type hostNetNSToPodEastWestMTU struct {
	check.ScenarioBase
}

func (s *hostNetNSToPodEastWestMTU) Name() string {
	return "host-netns-to-pod-ew-mtu"
}

func (s *hostNetNSToPodEastWestMTU) Run(ctx context.Context, t *check.Test) {
	ct := t.Context()
	nsMTU := northSouthMTU(t)

	// The echo reply leaves the echo pod via the pod route MTU, which can be
	// lower than the host-to-pod path MTU (e.g. native routing with WireGuard).
	// The reply is sent without DF, so the pod stack fragments it and Cilium
	// drops fragmented ICMP. All Cilium pods share the same route MTU, so read
	// it from a client pod, since the echo image may lack iproute2.
	var podMTU int
	for _, client := range ct.ClientPods() {
		podMTU = podRouteMTU(ctx, t, client, features.IPFamilyV4)
		break
	}

	var i int
	for _, src := range ct.HostNetNSPodsByNode() {
		if src.Outside {
			continue
		}

		var echo check.Pod
		var found bool
		for _, pod := range ct.EchoPods() {
			if pod.Pod.Status.HostIP != src.Pod.Status.HostIP {
				echo, found = pod, true
				break
			}
		}
		if !found {
			t.Fatalf("No echo pod found on a different node than host netns pod %s", src.Name())
		}

		nodeMTU := podRouteMTU(ctx, t, src, features.IPFamilyV4)
		if nodeMTU-nsMTU < minNorthSouthMTUGap {
			t.Logf("Skipping node %s: N/S MTU gap %d < required %d (nodeMTU=%d nsMTU=%d)",
				src.Name(), nodeMTU-nsMTU, minNorthSouthMTUGap, nodeMTU, nsMTU)
			continue
		}

		t.NewAction(s, fmt.Sprintf("%s-%d", echo.Name(), i), &src, echo, features.IPFamilyV4).Run(func(a *check.Action) {
			a.ExecInPod(ctx, a.CurlCommand(echo))

			echoIP := echo.Address(features.IPFamilyV4)

			// Use the kernel's cached path MTU to the echo pod as the basis for
			// the ping size. The host-side route may have a lower MTU than the
			// host interface (e.g. 1450 on VXLAN). Pinging at the host device MTU
			// would hit a "message too long" kernel error unrelated to N/S enforcement.
			pathMTU := nodeMTU
			if m, ok := routeGetMTU(ctx, a, src, echoIP); ok {
				pathMTU = m
			}
			if podMTU > 0 && podMTU < pathMTU {
				pathMTU = podMTU
			}

			// A DF ping at the path MTU must succeed: host-to-pod traffic is
			// east-west and must not be limited by the N/S MTU.
			a.ExecInPod(ctx, ct.PingCommand(echo, features.IPFamilyV4,
				"-M", "do",
				"-s", strconv.Itoa(pathMTU-HdrSizeIPv4-HdrSizeICMPEcho),
			))

			if mtu, ok := routeGetMTU(ctx, a, src, echoIP); ok && mtu <= nsMTU {
				a.Fatalf("Route from host netns to pod %s has mtu %d, must exceed north-south MTU %d", echoIP, mtu, nsMTU)
			}
		})
		i++
	}
}

func northSouthMTU(t *check.Test) int {
	mode := t.Context().Features[features.NorthSouthMTU].Mode
	mtu, err := strconv.Atoi(mode)
	if err != nil {
		t.Fatalf("Failed to parse north-south MTU %q: %s", mode, err)
	}
	return mtu
}

// podRouteMTU returns the MTU of the pod's default route, falling back to
// the MTU of eth0 when the route carries none.
func podRouteMTU(ctx context.Context, t *check.Test, pod check.Pod, ipFam features.IPFamily) int {
	ipFlag := ""
	if ipFam == features.IPFamilyV6 {
		ipFlag = " -6"
	}
	cmds := [][]string{
		{"/bin/sh", "-c", fmt.Sprintf("ip%s route show default | grep -oE 'mtu [^ ]*' | cut -d' ' -f2", ipFlag)},
		{"/bin/sh", "-c", "cat /sys/class/net/eth0/mtu"},
	}

	var mtuStr string
	for _, cmd := range cmds {
		t.Debugf("Running %s", strings.Join(cmd, " "))
		out, err := pod.K8sClient.ExecInPod(ctx, pod.Pod.Namespace, pod.Pod.Name, "", cmd)
		if err != nil {
			t.Fatalf("Failed to get MTU in pod %s: %s", pod.Name(), err)
		}
		if mtuStr = strings.TrimSpace(out.String()); mtuStr != "" {
			break
		}
	}

	mtu, err := strconv.Atoi(mtuStr)
	if err != nil {
		t.Fatalf("Failed to parse MTU %q in pod %s: %s", mtuStr, pod.Name(), err)
	}
	t.Debugf("Derived MTU for pod %s: %d", pod.Name(), mtu)
	return mtu
}

// routeGetMTU returns the mtu reported by `ip -4 route get` in the pod, which
// includes PMTU exceptions cached by the kernel.
func routeGetMTU(ctx context.Context, a *check.Action, pod check.Pod, ip string) (int, bool) {
	cmd := []string{"ip", "-4", "route", "get", ip}
	a.Debugf("Running %s", strings.Join(cmd, " "))
	out, err := pod.K8sClient.ExecInPod(ctx, pod.Pod.Namespace, pod.Pod.Name, "", cmd)
	if err != nil {
		a.Fatalf("Failed to get route to %s in pod %s: %s", ip, pod.Name(), err)
	}
	a.Debugf("Route to %s: %s", ip, strings.TrimSpace(out.String()))

	m := routeMTURegex.FindStringSubmatch(out.String())
	if m == nil {
		return 0, false
	}
	mtu, err := strconv.Atoi(m[1])
	if err != nil {
		a.Fatalf("Failed to parse route mtu %q: %s", m[1], err)
	}
	return mtu, true
}
