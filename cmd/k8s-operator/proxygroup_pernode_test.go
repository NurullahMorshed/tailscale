// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !plan9

package main

import (
	"testing"
	"time"

	"go.uber.org/zap"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	tsapi "tailscale.com/k8s-operator/apis/v1alpha1"
	"tailscale.com/k8s-operator/reconciler/tailscaled"
	"tailscale.com/k8s-operator/tsclient"
	"tailscale.com/tstest"
)

func TestTolerates(t *testing.T) {
	gpu := corev1.Taint{Key: "nvidia.com/gpu", Value: "present", Effect: corev1.TaintEffectNoSchedule}
	for _, tc := range []struct {
		name string
		tol  corev1.Toleration
		want bool
	}{
		{"exists by key", corev1.Toleration{Key: "nvidia.com/gpu", Operator: corev1.TolerationOpExists}, true},
		{"equal by value", corev1.Toleration{Key: "nvidia.com/gpu", Value: "present"}, true},
		{"equal wrong value", corev1.Toleration{Key: "nvidia.com/gpu", Value: "absent"}, false},
		{"other key", corev1.Toleration{Key: "dedicated", Operator: corev1.TolerationOpExists}, false},
		{"wrong effect", corev1.Toleration{Key: "nvidia.com/gpu", Operator: corev1.TolerationOpExists, Effect: corev1.TaintEffectNoExecute}, false},
		{"exists everything", corev1.Toleration{Operator: corev1.TolerationOpExists}, true},
		{"empty key equal", corev1.Toleration{Value: "present"}, false},
	} {
		if got := tolerates(tc.tol, gpu); got != tc.want {
			t.Errorf("%s: tolerates = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func perNodeTestNode(name string, mut ...func(*corev1.Node)) *corev1.Node {
	n := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{"inworld.ai/gpu-pool": "b200"}},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{
			Type:   corev1.NodeReady,
			Status: corev1.ConditionTrue,
		}}},
	}
	for _, f := range mut {
		f(n)
	}
	return n
}

func TestProxyGroupPerNode(t *testing.T) {
	gpuTaint := corev1.Taint{Key: "nvidia.com/gpu", Value: "present", Effect: corev1.TaintEffectNoSchedule}
	pc := &tsapi.ProxyClass{
		ObjectMeta: metav1.ObjectMeta{Name: "gpu", Generation: 1},
		Spec: tsapi.ProxyClassSpec{StatefulSet: &tsapi.StatefulSet{Pod: &tsapi.Pod{
			NodeSelector: map[string]string{"inworld.ai/gpu-pool": "b200"},
			Tolerations:  []corev1.Toleration{{Key: "nvidia.com/gpu", Operator: corev1.TolerationOpExists}},
		}}},
	}
	nodes := []client.Object{
		perNodeTestNode("gpu-a"),
		perNodeTestNode("gpu-b", func(n *corev1.Node) { n.Spec.Taints = []corev1.Taint{gpuTaint} }),
		perNodeTestNode("gpu-c", func(n *corev1.Node) {
			n.Spec.Taints = []corev1.Taint{{Key: "nvidia.com/gpu", Effect: corev1.TaintEffectPreferNoSchedule}}
		}),
		// Not eligible: cordoned, not Ready, an untolerated taint, outside the selector.
		perNodeTestNode("gpu-cordoned", func(n *corev1.Node) { n.Spec.Unschedulable = true }),
		perNodeTestNode("gpu-notready", func(n *corev1.Node) { n.Status.Conditions[0].Status = corev1.ConditionFalse }),
		perNodeTestNode("gpu-dedicated", func(n *corev1.Node) {
			n.Spec.Taints = []corev1.Taint{{Key: "dedicated", Value: "train", Effect: corev1.TaintEffectNoSchedule}}
		}),
		perNodeTestNode("cpu-a", func(n *corev1.Node) { n.Labels = map[string]string{"pool": "cpu"} }),
	}
	fc := fake.NewClientBuilder().
		WithScheme(tsapi.GlobalScheme).
		WithObjects(append(nodes, pc)...).
		WithStatusSubresource(pc, &tsapi.ProxyGroup{}).
		Build()
	mustUpdateStatus(t, fc, "", pc.Name, func(p *tsapi.ProxyClass) {
		p.Status.Conditions = []metav1.Condition{{
			Type:               string(tsapi.ProxyClassReady),
			Status:             metav1.ConditionTrue,
			ObservedGeneration: 1,
		}}
	})
	clock := tstest.NewClock(tstest.ClockOpts{})
	zl, _ := zap.NewDevelopment()
	r := &ProxyGroupReconciler{
		tsNamespace:   tsNamespace,
		tsProxyImage:  testProxyImage,
		k8sProxyImage: testProxyImage,
		Client:        fc,
		log:           zl.Sugar(),
		clients:       tsclient.NewProvider(&fakeTSClient{}),
		clock:         clock,
		reissuer:      tailscaled.NewReissuer(),
	}
	pg := &tsapi.ProxyGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "ts-ingress-gpu",
			UID:         types.UID("ts-ingress-gpu-uid"),
			Annotations: map[string]string{AnnotationReplicasPerNode: "true"},
		},
		Spec: tsapi.ProxyGroupSpec{
			Type:       tsapi.ProxyGroupTypeIngress,
			ProxyClass: pc.Name,
			Replicas:   new(int32(7)), // ignored for a per-node group
		},
	}
	mustCreate(t, fc, pg)

	reconcileOnce := func(t *testing.T) (reconcile.Result, *appsv1.StatefulSet) {
		t.Helper()
		res, err := r.Reconcile(t.Context(), reconcile.Request{NamespacedName: types.NamespacedName{Name: pg.Name}})
		if err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		sts := &appsv1.StatefulSet{}
		if err := fc.Get(t.Context(), client.ObjectKey{Namespace: tsNamespace, Name: pg.Name}, sts); err != nil {
			t.Fatalf("get StatefulSet: %v", err)
		}
		return res, sts
	}
	replicas := func(sts *appsv1.StatefulSet) int32 { return *sts.Spec.Replicas }

	// gpu-a, gpu-b (tolerated taint) and gpu-c (PreferNoSchedule) take a replica.
	_, sts := reconcileOnce(t)
	if got := replicas(sts); got != 3 {
		t.Fatalf("replicas = %d, want 3 (one per eligible node)", got)
	}
	anti := sts.Spec.Template.Spec.Affinity.PodAntiAffinity
	if anti == nil || len(anti.RequiredDuringSchedulingIgnoredDuringExecution) != 1 ||
		anti.RequiredDuringSchedulingIgnoredDuringExecution[0].TopologyKey != corev1.LabelHostname ||
		len(anti.PreferredDuringSchedulingIgnoredDuringExecution) != 0 {
		t.Fatalf("pod anti-affinity = %+v, want one required hostname term", anti)
	}
	if got := anti.RequiredDuringSchedulingIgnoredDuringExecution[0].LabelSelector.MatchLabels[LabelParentName]; got != pg.Name {
		t.Errorf("anti-affinity selects group %q, want %q", got, pg.Name)
	}

	// A node joins: the group grows at once.
	mustCreate(t, fc, perNodeTestNode("gpu-d"))
	_, sts = reconcileOnce(t)
	if got := replicas(sts); got != 4 {
		t.Fatalf("after a node joins: replicas = %d, want 4", got)
	}

	// A node is cordoned: the group holds its size through the delay...
	mustUpdate(t, fc, "", "gpu-d", func(n *corev1.Node) { n.Spec.Unschedulable = true })
	res, sts := reconcileOnce(t)
	if got := replicas(sts); got != 4 {
		t.Fatalf("right after a node leaves: replicas = %d, want 4 (scale-down delayed)", got)
	}
	if res.RequeueAfter <= 0 || res.RequeueAfter > perNodeScaleDownDelay {
		t.Errorf("RequeueAfter = %v, want within the scale-down delay", res.RequeueAfter)
	}

	// ...and a node that comes back within it cancels the scale-down.
	mustUpdate(t, fc, "", "gpu-d", func(n *corev1.Node) { n.Spec.Unschedulable = false })
	clock.Advance(perNodeScaleDownDelay - time.Minute)
	if res, sts = reconcileOnce(t); replicas(sts) != 4 || res.RequeueAfter != 0 {
		t.Fatalf("node back: replicas = %d requeue %v, want 4 and no requeue", replicas(sts), res.RequeueAfter)
	}

	// Gone for longer than the delay: the group shrinks.
	mustUpdate(t, fc, "", "gpu-d", func(n *corev1.Node) { n.Spec.Unschedulable = true })
	reconcileOnce(t)
	clock.Advance(perNodeScaleDownDelay + time.Second)
	if _, sts = reconcileOnce(t); replicas(sts) != 3 {
		t.Fatalf("after the delay: replicas = %d, want 3", replicas(sts))
	}

	// No node matches: one replica is kept.
	mustUpdate(t, fc, "", pc.Name, func(p *tsapi.ProxyClass) {
		p.Spec.StatefulSet.Pod.NodeSelector = map[string]string{"inworld.ai/gpu-pool": "none"}
	})
	reconcileOnce(t)
	clock.Advance(perNodeScaleDownDelay + time.Second)
	if _, sts = reconcileOnce(t); replicas(sts) != 1 {
		t.Fatalf("no matching node: replicas = %d, want 1", replicas(sts))
	}
}

func TestPGReplicasPerNode(t *testing.T) {
	pg := &tsapi.ProxyGroup{Spec: tsapi.ProxyGroupSpec{Replicas: new(int32(2))}}
	if got := pgReplicas(pg); got != 2 {
		t.Errorf("plain group: %d, want spec.replicas 2", got)
	}
	pg.Annotations = map[string]string{annotationNodeReplicas: "5"}
	if got := pgReplicas(pg); got != 2 {
		t.Errorf("stored count without the per-node annotation must be ignored: %d", got)
	}
	pg.Annotations[AnnotationReplicasPerNode] = "true"
	if got := pgReplicas(pg); got != 5 {
		t.Errorf("per-node group: %d, want the stored count 5", got)
	}
	pg.Annotations[annotationNodeReplicas] = "garbage"
	if got := pgReplicas(pg); got != 2 {
		t.Errorf("unparseable stored count: %d, want the spec fallback 2", got)
	}
}

func TestProxyGroupScaleStatus(t *testing.T) {
	pg := &tsapi.ProxyGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "ts-egress", UID: types.UID("ts-egress-uid")},
		Spec:       tsapi.ProxyGroupSpec{Type: tsapi.ProxyGroupTypeEgress, Replicas: new(int32(3))},
	}
	fc := fake.NewClientBuilder().
		WithScheme(tsapi.GlobalScheme).
		WithObjects(pg).
		WithStatusSubresource(pg, &appsv1.StatefulSet{}).
		Build()
	zl, _ := zap.NewDevelopment()
	r := &ProxyGroupReconciler{
		tsNamespace:  tsNamespace,
		tsProxyImage: testProxyImage,
		Client:       fc,
		log:          zl.Sugar(),
		clients:      tsclient.NewProvider(&fakeTSClient{}),
		clock:        tstest.NewClock(tstest.ClockOpts{}),
		reissuer:     tailscaled.NewReissuer(),
	}
	expectReconciled(t, r, "", pg.Name)

	// The StatefulSet controller reports two Pods so far.
	mustUpdateStatus(t, fc, tsNamespace, pg.Name, func(s *appsv1.StatefulSet) { s.Status.Replicas = 2 })
	expectReconciled(t, r, "", pg.Name)

	got := new(tsapi.ProxyGroup)
	if err := fc.Get(t.Context(), client.ObjectKey{Name: pg.Name}, got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Replicas != 2 {
		t.Errorf("status.replicas = %d, want the StatefulSet's 2", got.Status.Replicas)
	}
	want := "tailscale.com/managed=true,tailscale.com/parent-resource=ts-egress,tailscale.com/parent-resource-type=proxygroup"
	if got.Status.Selector != want {
		t.Errorf("status.selector = %q, want %q", got.Status.Selector, want)
	}
}

func TestProxyGroupIngressReadinessProbe(t *testing.T) {
	setup := func(t *testing.T, probe bool, pcEnv []tsapi.Env) (*ProxyGroupReconciler, client.Client) {
		t.Helper()
		pc := &tsapi.ProxyClass{
			ObjectMeta: metav1.ObjectMeta{Name: "pc", Generation: 1},
			Spec: tsapi.ProxyClassSpec{StatefulSet: &tsapi.StatefulSet{Pod: &tsapi.Pod{
				TailscaleContainer: &tsapi.Container{Env: pcEnv},
			}}},
		}
		fc := fake.NewClientBuilder().
			WithScheme(tsapi.GlobalScheme).
			WithObjects(pc).
			WithStatusSubresource(pc, &tsapi.ProxyGroup{}).
			Build()
		mustUpdateStatus(t, fc, "", pc.Name, func(p *tsapi.ProxyClass) {
			p.Status.Conditions = []metav1.Condition{{Type: string(tsapi.ProxyClassReady), Status: metav1.ConditionTrue, ObservedGeneration: 1}}
		})
		zl, _ := zap.NewDevelopment()
		return &ProxyGroupReconciler{
			tsNamespace:           tsNamespace,
			tsProxyImage:          testProxyImage,
			k8sProxyImage:         testProxyImage,
			Client:                fc,
			log:                   zl.Sugar(),
			clients:               tsclient.NewProvider(&fakeTSClient{}),
			clock:                 tstest.NewClock(tstest.ClockOpts{}),
			reissuer:              tailscaled.NewReissuer(),
			ingressReadinessProbe: probe,
		}, fc
	}
	probeOf := func(t *testing.T, r *ProxyGroupReconciler, fc client.Client, typ tsapi.ProxyGroupType) *corev1.Probe {
		t.Helper()
		pg := &tsapi.ProxyGroup{
			ObjectMeta: metav1.ObjectMeta{Name: "pg-" + string(typ), UID: types.UID("uid-" + string(typ))},
			Spec:       tsapi.ProxyGroupSpec{Type: typ, ProxyClass: "pc", Replicas: new(int32(0))},
		}
		mustCreate(t, fc, pg)
		expectReconciled(t, r, "", pg.Name)
		sts := &appsv1.StatefulSet{}
		if err := fc.Get(t.Context(), client.ObjectKey{Namespace: tsNamespace, Name: pg.Name}, sts); err != nil {
			t.Fatalf("get StatefulSet: %v", err)
		}
		for _, c := range sts.Spec.Template.Spec.Containers {
			if isMainContainer(&c) {
				return c.ReadinessProbe
			}
		}
		t.Fatal("no tailscale container")
		return nil
	}

	r, fc := setup(t, true, nil)
	p := probeOf(t, r, fc, tsapi.ProxyGroupTypeIngress)
	if p == nil || p.HTTPGet == nil || p.HTTPGet.Path != "/readyz" || p.HTTPGet.Port.IntValue() != defaultLocalAddrPort {
		t.Errorf("ingress readiness probe = %+v, want GET /readyz on port %d", p, defaultLocalAddrPort)
	}
	if p := probeOf(t, r, fc, tsapi.ProxyGroupTypeEgress); p != nil && p.HTTPGet != nil && p.HTTPGet.Path == "/readyz" {
		t.Errorf("egress Pods got the ingress readiness probe: %+v", p)
	}

	r, fc = setup(t, false, nil)
	if p := probeOf(t, r, fc, tsapi.ProxyGroupTypeIngress); p != nil {
		t.Errorf("probe disabled, but ingress Pods got %+v", p)
	}

	r, fc = setup(t, true, []tsapi.Env{{Name: "TS_LOCAL_ADDR_PORT", Value: "127.0.0.1:9999"}})
	if p := probeOf(t, r, fc, tsapi.ProxyGroupTypeIngress); p != nil {
		t.Errorf("ProxyClass moved the local port, but ingress Pods got %+v", p)
	}
}
