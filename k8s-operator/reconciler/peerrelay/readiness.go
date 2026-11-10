// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !plan9

package peerrelay

import (
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	tsapi "tailscale.com/k8s-operator/apis/v1alpha1"
	"tailscale.com/k8s-operator/reconciler/tailscaled"
)

// The containerboot env vars that decide whether and where /healthz is served. A ProxyClass that sets either
// has taken the endpoint over, and the probe below can no longer count on it.
const (
	envLocalAddrPort     = "TS_LOCAL_ADDR_PORT"
	envEnableHealthCheck = "TS_ENABLE_HEALTH_CHECK"
)

// applyRollPacing (Inworld fork) paces the rolling update of a PeerRelay StatefulSet, which upstream leaves
// unpaced: with no readiness probe a replaced Pod is Ready as soon as its container starts, so a template
// change replaces every replica within seconds of each other and the peers relaying through them have no
// relay until tailscaled is back up.
//
// The readiness probe makes a Pod Ready only once containerboot's /healthz answers 200, i.e. the device is
// on the tailnet. That says nothing about peers reaching it, so minReadySeconds keeps the other replicas up
// while the new one's load balancer starts routing to it and peers find it: a peer with a working relay
// path asks every relay server for an endpoint once per upgradeUDPRelayInterval (wgengine/magicsock).
func (r *Reconciler) applyRollPacing(ss *appsv1.StatefulSet, pc *tsapi.ProxyClass) {
	if r.minReadySeconds > 0 {
		ss.Spec.MinReadySeconds = r.minReadySeconds
	}

	if !r.readinessProbe {
		return
	}

	if env := healthEndpointOverride(pc); env != "" {
		r.logger.Warnf("ProxyClass %s sets %s; not adding the peer relay readiness probe, which expects /healthz on port %d", pc.Name, env, tailscaled.HealthCheckPort)
		return
	}

	// A Pod's readiness also decides whether its replica's LoadBalancer Service forwards to it. The failure
	// window is therefore long: a short stall of containerboot's HTTP server must not take a relay that is
	// still forwarding out of its Service.
	ss.Spec.Template.Spec.Containers[0].ReadinessProbe = &corev1.Probe{
		ProbeHandler: corev1.ProbeHandler{
			HTTPGet: &corev1.HTTPGetAction{
				Path: "/healthz",
				Port: intstr.FromInt32(tailscaled.HealthCheckPort),
			},
		},
		PeriodSeconds:    5,
		TimeoutSeconds:   3,
		SuccessThreshold: 1,
		FailureThreshold: 6,
	}
}

// healthEndpointOverride returns the name of the env var with which pc moves /healthz away from the port the
// StatefulSet declares or switches it, or "" if pc leaves the endpoint alone.
func healthEndpointOverride(pc *tsapi.ProxyClass) string {
	if pc == nil || pc.Spec.StatefulSet == nil || pc.Spec.StatefulSet.Pod == nil || pc.Spec.StatefulSet.Pod.TailscaleContainer == nil {
		return ""
	}

	for _, e := range pc.Spec.StatefulSet.Pod.TailscaleContainer.Env {
		if name := string(e.Name); name == envLocalAddrPort || name == envEnableHealthCheck {
			return name
		}
	}

	return ""
}
