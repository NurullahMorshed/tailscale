// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !plan9

package peerrelay_test

import (
	"testing"

	"go.uber.org/zap"
	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	tsapi "tailscale.com/k8s-operator/apis/v1alpha1"
	"tailscale.com/k8s-operator/reconciler/peerrelay"
	"tailscale.com/k8s-operator/reconciler/tailscaled"
)

// TestReconciler_RollPacing covers the Inworld fork's opt-in pacing of a PeerRelay StatefulSet's rolling update:
// a readiness probe on containerboot's /healthz and minReadySeconds.
func TestReconciler_RollPacing(t *testing.T) {
	t.Parallel()

	localAddrPortClass := &tsapi.ProxyClass{
		ObjectMeta: metav1.ObjectMeta{Name: "moved-local-addr"},
		Spec: tsapi.ProxyClassSpec{
			StatefulSet: &tsapi.StatefulSet{
				Pod: &tsapi.Pod{
					TailscaleContainer: &tsapi.Container{
						Env: []tsapi.Env{{Name: "TS_LOCAL_ADDR_PORT", Value: "$(POD_IP):9100"}},
					},
				},
			},
		},
	}

	healthCheckOffClass := &tsapi.ProxyClass{
		ObjectMeta: metav1.ObjectMeta{Name: "health-check-off"},
		Spec: tsapi.ProxyClassSpec{
			StatefulSet: &tsapi.StatefulSet{
				Pod: &tsapi.Pod{
					TailscaleContainer: &tsapi.Container{
						Env: []tsapi.Env{{Name: "TS_ENABLE_HEALTH_CHECK", Value: "false"}},
					},
				},
			},
		},
	}

	unrelatedEnvClass := &tsapi.ProxyClass{
		ObjectMeta: metav1.ObjectMeta{Name: "unrelated-env"},
		Spec: tsapi.ProxyClassSpec{
			StatefulSet: &tsapi.StatefulSet{
				Pod: &tsapi.Pod{
					TailscaleContainer: &tsapi.Container{
						Env: []tsapi.Env{{Name: "TS_ENABLE_METRICS", Value: "true"}},
					},
				},
			},
		},
	}

	tests := []struct {
		name            string
		readinessProbe  bool
		minReadySeconds int32
		proxyClass      *tsapi.ProxyClass
		wantProbe       bool
		wantMinReady    int32
	}{
		{
			name: "unset_leaves_the_statefulset_as_upstream_builds_it",
		},
		{
			name:            "probe_and_min_ready_seconds",
			readinessProbe:  true,
			minReadySeconds: 120,
			wantProbe:       true,
			wantMinReady:    120,
		},
		{
			name:           "probe_only",
			readinessProbe: true,
			wantProbe:      true,
		},
		{
			name:            "min_ready_seconds_only",
			minReadySeconds: 60,
			wantMinReady:    60,
		},
		{
			// /healthz is no longer on the port the probe names, so a probe would hold the Pod unready forever.
			name:            "no_probe_when_the_proxyclass_moves_the_local_address",
			readinessProbe:  true,
			minReadySeconds: 120,
			proxyClass:      localAddrPortClass,
			wantMinReady:    120,
		},
		{
			// containerboot then serves no /healthz at all.
			name:           "no_probe_when_the_proxyclass_sets_the_health_check_switch",
			readinessProbe: true,
			proxyClass:     healthCheckOffClass,
		},
		{
			name:           "probe_kept_when_the_proxyclass_sets_other_env",
			readinessProbe: true,
			proxyClass:     unrelatedEnvClass,
			wantProbe:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			logger, err := zap.NewDevelopment()
			if err != nil {
				t.Fatal(err)
			}

			pr := &tsapi.PeerRelay{ObjectMeta: metav1.ObjectMeta{Name: "test"}}
			builder := fake.NewClientBuilder().WithInterceptorFuncs(applyPatchInterceptor()).
				WithScheme(tsapi.GlobalScheme).
				WithStatusSubresource(&tsapi.PeerRelay{}, &appsv1.StatefulSet{})
			if tt.proxyClass != nil {
				pr.Spec.ProxyClass = tt.proxyClass.Name
				builder = builder.WithObjects(tt.proxyClass.DeepCopy())
			}
			fc := builder.WithObjects(pr).Build()

			r := peerrelay.NewReconciler(peerrelay.ReconcilerOptions{
				Client:             fc,
				TailscaleNamespace: tailscaleNamespace,
				ProxyImage:         testProxyImage,
				DefaultTags:        []string{"tag:test-peer-relay"},
				Clients:            &fakeClientProvider{client: &fakeTSClient{}},
				Resolver:           testResolver,
				Logger:             logger.Sugar(),
				ReadinessProbe:     tt.readinessProbe,
				MinReadySeconds:    tt.minReadySeconds,
			})

			if _, err = r.Reconcile(t.Context(), reconcile.Request{NamespacedName: types.NamespacedName{Name: "test"}}); err != nil {
				t.Fatal(err)
			}

			var ss appsv1.StatefulSet
			if err = fc.Get(t.Context(), types.NamespacedName{Namespace: tailscaleNamespace, Name: "peerrelay-test"}, &ss); err != nil {
				t.Fatal(err)
			}

			if got := ss.Spec.MinReadySeconds; got != tt.wantMinReady {
				t.Errorf("minReadySeconds = %d, want %d", got, tt.wantMinReady)
			}

			if len(ss.Spec.Template.Spec.Containers) != 1 {
				t.Fatalf("expected 1 container, got %d", len(ss.Spec.Template.Spec.Containers))
			}

			probe := ss.Spec.Template.Spec.Containers[0].ReadinessProbe
			if !tt.wantProbe {
				if probe != nil {
					t.Fatalf("expected no readiness probe, got %+v", probe)
				}
				return
			}

			if probe == nil || probe.HTTPGet == nil {
				t.Fatalf("expected an HTTP readiness probe, got %+v", probe)
			}
			if got := probe.HTTPGet.Path; got != "/healthz" {
				t.Errorf("probe path = %q, want /healthz", got)
			}
			if got := probe.HTTPGet.Port.IntValue(); got != tailscaled.HealthCheckPort {
				t.Errorf("probe port = %d, want %d", got, tailscaled.HealthCheckPort)
			}

			// Readiness also decides whether the replica's LoadBalancer Service forwards to it, so the
			// probe has to outlast a short stall of the health endpoint on a relay that still forwards.
			if got := probe.PeriodSeconds * probe.FailureThreshold; got < 30 {
				t.Errorf("probe takes a running Pod out after %ds of failures, want at least 30s", got)
			}
		})
	}
}
