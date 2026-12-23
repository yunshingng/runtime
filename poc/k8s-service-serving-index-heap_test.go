package podcertssigner

import (
	"context"
	"fmt"
	"strings"
	goruntime "runtime"
	"runtime/debug"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	corev1clients "k8s.io/client-go/kubernetes/typed/core/v1"
	corev1listers "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
)

type noRecordServiceGetter struct {
	corev1clients.ServicesGetter
}

func (noRecordServiceGetter) Services(string) corev1clients.ServiceInterface {
	return noRecordServiceClient{}
}

type noRecordServiceClient struct {
	corev1clients.ServiceInterface
}

func (noRecordServiceClient) Get(_ context.Context, name string, _ metav1.GetOptions) (*corev1.Service, error) {
	return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "services"}, name)
}

func newHeapMeasurementMapper() *KubeServiceCATemplateMapper {
	indexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{
		cache.NamespaceIndex: cache.MetaNamespaceIndexFunc,
	})
	return NewKubeServiceCATemplateMapper(
		noRecordServiceGetter{},
		nil, // checkServiceForPod does not use the informer
		corev1listers.NewServiceLister(indexer),
		"cluster.local",
	)
}

// TestMissingServiceIndexHeapRetentionScaling measures the production
// checkServiceForPod path with a non-recording Service client. The measured
// live heap is sampled after full GC and includes retained map/slice data and
// the PCR-name and missing-Service strings referenced by the index.
func TestMissingServiceIndexHeapRetentionScaling(t *testing.T) {
	const namespace = "tenant"
	cases := []struct {
		name           string
		count          int
		uniqueServices bool
	}{
		{name: "same_service_10k", count: 10000},
		{name: "same_service_100k", count: 100000},
		{name: "same_service_1m", count: 1000000},
		{name: "unique_services_10k", count: 10000, uniqueServices: true},
		{name: "unique_services_100k", count: 100000, uniqueServices: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mapper := newHeapMeasurementMapper()
			goruntime.GC()
			debug.FreeOSMemory()
			var before goruntime.MemStats
			goruntime.ReadMemStats(&before)

			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: namespace,
					Name:      "heap-measurement-pod",
				},
			}
			start := time.Now()
			for i := 0; i < tc.count; i++ {
				// Each PCR came from a separately decoded API object; clone its
				// Namespace string so the retained slice value models that allocation.
				requestNamespace := strings.Clone(namespace)
				pcrName := fmt.Sprintf("pcr-%08d", i)
				serviceName := "never-created-service"
				if tc.uniqueServices {
					// DNS-1123-valid, unique Service names model a tenant creating
					// Pods that each point at a different absent Service.
					serviceName = fmt.Sprintf("missing-%08d", i)
				}
				event, err := mapper.checkServiceForPod(
					context.Background(), requestNamespace, serviceName, pcrName, pod,
				)
				if err != nil {
					t.Fatalf("check missing Service at iteration %d: %v", i, err)
				}
				if event == nil || event.Reason != refServiceNotFoundReason {
					t.Fatalf("iteration %d: expected %q event, got %#v", i, refServiceNotFoundReason, event)
				}
			}
			elapsed := time.Since(start)
			goruntime.GC()
			debug.FreeOSMemory()
			var after goruntime.MemStats
			goruntime.ReadMemStats(&after)

			refs := 0
			for _, pcrKeys := range mapper.missingServices {
				refs += len(pcrKeys)
			}
			if refs != tc.count {
				t.Fatalf("expected %d retained references, got %d", tc.count, refs)
			}
			delta := int64(after.HeapAlloc) - int64(before.HeapAlloc)
			bytesPerRef := float64(0)
			if tc.count > 0 {
				bytesPerRef = float64(delta) / float64(tc.count)
			}
			opsPerSecond := float64(0)
			if elapsed > 0 && tc.count > 0 {
				opsPerSecond = float64(tc.count) / elapsed.Seconds()
			}
			t.Logf(
				"HEAP_RETENTION shape=%s refs=%d map_keys=%d heap_before=%d heap_after_gc=%d retained_heap_delta=%d bytes_per_reference=%.2f elapsed_ms=%d mapper_ops_per_second=%.0f",
				tc.name, refs, len(mapper.missingServices), before.HeapAlloc, after.HeapAlloc, delta, bytesPerRef, elapsed.Milliseconds(), opsPerSecond,
			)
			goruntime.KeepAlive(mapper)
		})
	}
}
