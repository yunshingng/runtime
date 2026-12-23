package podcertssigner

import (
	"context"
	"fmt"
	goruntime "runtime"
	"runtime/debug"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	corev1clients "k8s.io/client-go/kubernetes/typed/core/v1"
	corev1listers "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
)

// These wrappers implement only the Service GET path used by
// liveFallbackGet. Embedding the interfaces keeps unrelated methods
// satisfied without allocating or recording client-go fake actions.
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
// checkServiceForPod path, rather than estimating from struct sizes.
// It uses a non-recording Service client so transient fake-client actions
// cannot pollute the retained-heap measurement. The measured live heap
// includes mapper map/slice allocations and retained PCR-name strings,
// after a full GC.
func TestMissingServiceIndexHeapRetentionScaling(t *testing.T) {
	const (
		namespace      = "tenant"
		missingService = "never-created-service"
	)
	counts := []int{0, 10000, 50000, 100000}

	for _, count := range counts {
		t.Run(fmt.Sprintf("refs_%d", count), func(t *testing.T) {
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
			for i := 0; i < count; i++ {
				pcrName := fmt.Sprintf("pcr-%08d", i)
				event, err := mapper.checkServiceForPod(
					context.Background(), namespace, missingService, pcrName, pod,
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

			key := types.NamespacedName{Namespace: namespace, Name: missingService}
			refs := len(mapper.missingServices[key])
			if refs != count {
				t.Fatalf("expected %d retained references, got %d", count, refs)
			}
			delta := int64(after.HeapAlloc) - int64(before.HeapAlloc)
			bytesPerRef := float64(0)
			if count > 0 {
				bytesPerRef = float64(delta) / float64(count)
			}
			opsPerSecond := float64(0)
			if elapsed > 0 && count > 0 {
				opsPerSecond = float64(count) / elapsed.Seconds()
			}
			t.Logf(
				"HEAP_RETENTION refs=%d heap_before=%d heap_after_gc=%d retained_heap_delta=%d bytes_per_reference=%.2f elapsed_ms=%d mapper_ops_per_second=%.0f",
				refs, before.HeapAlloc, after.HeapAlloc, delta, bytesPerRef, elapsed.Milliseconds(), opsPerSecond,
			)

			// Keep the mapper alive until after the heap measurement.
			goruntime.KeepAlive(mapper)
		})
	}
}
