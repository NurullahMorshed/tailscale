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

// envLocalAddrPort is the containerboot env var that moves the address /healthz is served on.
const envLocalAddrPort = "TS_LOCAL_ADDR_PORT"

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

	if movesLocalAddrPort(pc) {
		r.logger.Warnf("ProxyClass %s sets %s; not adding the peer relay readiness probe, which expects /healthz on port %d", pc.Name, envLocalAddrPort, tailscaled.HealthCheckPort)
		return
	}

	ss.Spec.Template.Spec.Containers[0].ReadinessProbe = &corev1.Probe{
		ProbeHandler: corev1.ProbeHandler{
			HTTPGet: &corev1.HTTPGetAction{
				Path: "/healthz",
				Port: intstr.FromInt32(tailscaled.HealthCheckPort),
			},
		},
		PeriodSeconds:    2,
		TimeoutSeconds:   2,
		SuccessThreshold: 1,
		FailureThreshold: 3,
	}
}

// movesLocalAddrPort reports whether pc points containerboot's local address, and so /healthz, away from the
// port the StatefulSet declares.
func movesLocalAddrPort(pc *tsapi.ProxyClass) bool {
	if pc == nil || pc.Spec.StatefulSet == nil || pc.Spec.StatefulSet.Pod == nil || pc.Spec.StatefulSet.Pod.TailscaleContainer == nil {
		return false
	}

	for _, e := range pc.Spec.StatefulSet.Pod.TailscaleContainer.Env {
		if string(e.Name) == envLocalAddrPort {
			return true
		}
	}

	return false
}
