// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !plan9

package main

// One replica per node (Inworld fork).
//
// A ProxyGroup annotated with AnnotationReplicasPerNode="true" behaves like a
// DaemonSet: it gets one replica on every node its Pods may run on, and no
// two of its Pods share a node. The nodes are those matching its ProxyClass's
// spec.statefulSet.pod.nodeSelector whose taints its tolerations tolerate,
// and that are Ready and not cordoned. spec.replicas is ignored for such a
// group.
//
// The count is written to the ProxyGroup as annotationNodeReplicas, which
// pgReplicas reads, so every reconciler that sizes things per replica (config
// Secrets, status, Service readiness) agrees on it. It grows as soon as a
// node joins and shrinks only after it has stayed lower for
// perNodeScaleDownDelay, so a node reboot does not delete and re-create a
// tailnet device. It never drops below 1: a group whose selector matches no
// node keeps one (Pending) replica and its device rather than vanishing.
//
// Unlike a DaemonSet, replicas are StatefulSet ordinals, not bound to nodes:
// when a node other than the one running the highest ordinal leaves, its Pod
// goes Pending until the scale-down removes the highest ordinal and frees a
// node for it.

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"go.uber.org/zap"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	tsapi "tailscale.com/k8s-operator/apis/v1alpha1"
)

const (
	// AnnotationReplicasPerNode set to "true" on a ProxyGroup runs one
	// replica on every node its ProxyClass selects.
	AnnotationReplicasPerNode = "inworld.ai/replicas-per-node"
	// annotationNodeReplicas is the replica count the operator computed for
	// a per-node ProxyGroup. Written by the operator only.
	annotationNodeReplicas = "inworld.ai/node-replicas"

	perNodeScaleDownDelay = 5 * time.Minute
)

func pgPerNode(pg *tsapi.ProxyGroup) bool {
	return pg.Annotations[AnnotationReplicasPerNode] == "true"
}

// pgNodeReplicas returns the count stored on a per-node ProxyGroup, and
// whether one is stored.
func pgNodeReplicas(pg *tsapi.ProxyGroup) (int32, bool) {
	if !pgPerNode(pg) {
		return 0, false
	}
	n, err := strconv.ParseInt(pg.Annotations[annotationNodeReplicas], 10, 32)
	if err != nil || n < 1 {
		return 0, false
	}
	return int32(n), true
}

// ensureNodeReplicas recomputes a per-node ProxyGroup's replica count from
// the nodes and stores it on the ProxyGroup. It returns how long to wait
// before checking again when a scale-down is being held back.
func (r *ProxyGroupReconciler) ensureNodeReplicas(ctx context.Context, pg *tsapi.ProxyGroup, logger *zap.SugaredLogger) (time.Duration, error) {
	var nodeSelector map[string]string
	var tolerations []corev1.Toleration
	if pc, err := r.proxyClassForPG(ctx, pg); err != nil {
		return 0, err
	} else if pc != nil && pc.Spec.StatefulSet != nil && pc.Spec.StatefulSet.Pod != nil {
		nodeSelector = pc.Spec.StatefulSet.Pod.NodeSelector
		tolerations = pc.Spec.StatefulSet.Pod.Tolerations
	}

	nodes := new(corev1.NodeList)
	if err := r.List(ctx, nodes, client.MatchingLabelsSelector{Selector: labels.SelectorFromSet(nodeSelector)}); err != nil {
		return 0, fmt.Errorf("error listing nodes: %w", err)
	}
	var want int32
	for i := range nodes.Items {
		if nodeTakesProxy(&nodes.Items[i], tolerations) {
			want++
		}
	}
	if want < 1 {
		logger.Warnf("no node matches the ProxyClass node selector and tolerations; keeping one replica")
		want = 1
	}

	have, stored := pgNodeReplicas(pg)
	if stored && want < have {
		now := r.clock.Now()
		r.mu.Lock()
		if r.perNodeShrinkSince == nil {
			r.perNodeShrinkSince = map[string]time.Time{}
		}
		since, ok := r.perNodeShrinkSince[pg.Name]
		if !ok {
			since = now
			r.perNodeShrinkSince[pg.Name] = now
		}
		r.mu.Unlock()
		if wait := perNodeScaleDownDelay - now.Sub(since); wait > 0 {
			logger.Infof("%d nodes now take a replica, %d replicas running; scaling down in %s unless nodes return", want, have, wait.Round(time.Second))
			return wait, nil
		}
	}
	r.mu.Lock()
	delete(r.perNodeShrinkSince, pg.Name)
	r.mu.Unlock()
	if stored && want == have {
		return 0, nil
	}

	logger.Infof("one replica per node: %d -> %d replicas", have, want)
	patch := client.MergeFrom(pg.DeepCopy())
	if pg.Annotations == nil {
		pg.Annotations = map[string]string{}
	}
	pg.Annotations[annotationNodeReplicas] = strconv.Itoa(int(want))
	if err := r.Patch(ctx, pg, patch); err != nil {
		return 0, fmt.Errorf("error storing the per-node replica count: %w", err)
	}
	return 0, nil
}

// proxyClassForPG returns the ProxyClass a ProxyGroup uses, or nil when it
// uses none or it does not exist yet (reconcilePG reports that).
func (r *ProxyGroupReconciler) proxyClassForPG(ctx context.Context, pg *tsapi.ProxyGroup) (*tsapi.ProxyClass, error) {
	name := r.defaultProxyClass
	if pg.Spec.ProxyClass != "" {
		name = pg.Spec.ProxyClass
	}
	if name == "" {
		return nil, nil
	}
	pc := new(tsapi.ProxyClass)
	if err := r.Get(ctx, types.NamespacedName{Name: name}, pc); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	return pc, nil
}

// nodeTakesProxy reports whether a per-node ProxyGroup Pod with these
// tolerations belongs on node n: the node is Ready, not cordoned or being
// deleted, and every NoSchedule or NoExecute taint on it is tolerated.
func nodeTakesProxy(n *corev1.Node, tolerations []corev1.Toleration) bool {
	if n.Spec.Unschedulable || n.DeletionTimestamp != nil {
		return false
	}
	ready := false
	for _, c := range n.Status.Conditions {
		if c.Type == corev1.NodeReady {
			ready = c.Status == corev1.ConditionTrue
		}
	}
	if !ready {
		return false
	}
	for _, taint := range n.Spec.Taints {
		if taint.Effect == corev1.TaintEffectPreferNoSchedule {
			continue
		}
		tolerated := false
		for _, t := range tolerations {
			if tolerates(t, taint) {
				tolerated = true
				break
			}
		}
		if !tolerated {
			return false
		}
	}
	return true
}

// tolerates is the scheduler's toleration match for the Equal and Exists
// operators, which are all a ProxyClass toleration uses.
func tolerates(t corev1.Toleration, taint corev1.Taint) bool {
	if t.Effect != "" && t.Effect != taint.Effect {
		return false
	}
	if t.Key != "" && t.Key != taint.Key {
		return false
	}
	switch t.Operator {
	case corev1.TolerationOpExists:
		return true
	case "", corev1.TolerationOpEqual:
		return t.Key != "" && t.Value == taint.Value
	}
	return false
}

// applyPerNodeAntiAffinity makes the scheduler place at most one of the
// group's Pods on a node. It replaces any Pod anti-affinity from the
// ProxyClass, whose soft spread this supersedes.
func applyPerNodeAntiAffinity(ss *appsv1.StatefulSet, pg *tsapi.ProxyGroup) {
	spec := &ss.Spec.Template.Spec
	if spec.Affinity == nil {
		spec.Affinity = &corev1.Affinity{}
	}
	spec.Affinity.PodAntiAffinity = &corev1.PodAntiAffinity{
		RequiredDuringSchedulingIgnoredDuringExecution: []corev1.PodAffinityTerm{{
			TopologyKey: corev1.LabelHostname,
			LabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{
				LabelParentType: "proxygroup",
				LabelParentName: pg.Name,
			}},
		}},
	}
}
