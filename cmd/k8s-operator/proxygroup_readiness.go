// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !plan9

package main

import (
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// applyIngressReadinessProbe makes an ingress ProxyGroup Pod Ready only once
// it serves its Tailscale Services: the forwarding rules are installed,
// tailscaled runs, and control has made it a host of every configured
// Service (our proxy image's /readyz on the local address, port 9002 by
// default). A Pod can then be counted on as soon as it is Ready: rollouts
// (our rollout script, StatefulSet) wait for it, and a Pod that cannot serve is not
// mistaken for one that can.
func applyIngressReadinessProbe(ss *appsv1.StatefulSet) {
	for i := range ss.Spec.Template.Spec.Containers {
		c := &ss.Spec.Template.Spec.Containers[i]
		if !isMainContainer(c) {
			continue
		}
		c.ReadinessProbe = &corev1.Probe{
			ProbeHandler: corev1.ProbeHandler{
				HTTPGet: &corev1.HTTPGetAction{
					Path: "/readyz",
					Port: intstr.FromInt(defaultLocalAddrPort),
				},
			},
			PeriodSeconds:    2,
			TimeoutSeconds:   2,
			SuccessThreshold: 1,
			FailureThreshold: 3,
		}
	}
}
