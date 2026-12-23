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
	"k8s.io/apimachinery/pkg/types"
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


// recordFirstMissingFromUserAnnotation mirrors the production ServiceNames loop:
// SplitSeq yields a substring of the original annotation value, and the mapper
// stores that substring as missingServices' map-key Name.
func recordFirstMissingFromUserAnnotation(
	t *testing.T,
	mapper *KubeServiceCATemplateMapper,
	namespace, pcrName, userAnnotation string,
	pod *corev1.Pod,
) error {
	t.Helper()
	pcr := newPCRBuilder(t, namespace).WithSigner("kubernetes.io/service-serving").B()
	pcr.Name = pcrName
	pcr.Spec.UnverifiedUserAnnotations["kubernetes.io/service-names"] = userAnnotation

	_, event, err := mapper.MapPodCertRequestToX509Template(
		context.Background(), pcr, pod,
	)
	if err != nil {
		return err
	}
	if event == nil || event.Reason != refServiceNotFoundReason {
		return fmt.Errorf("expected %q event, got %#v", refServiceNotFoundReason, event)
	}
	return nil
}

// TestMissingServiceIndexRetainsWholeAnnotationBackingStrings demonstrates
// that a short service-name substring retained as a map key keeps the entire
// userAnnotations value backing string live. The value is sized to the
// Kubernetes 256 KiB aggregate annotation limit (including the key).
func TestMissingServiceIndexRetainsWholeAnnotationBackingStrings(t *testing.T) {
	const (
		namespace        = "tenant"
		annotationKey    = "kubernetes.io/service-names"
		maxAnnotationB   = 256 * (1 << 10)
		annotationValueB = maxAnnotationB - len(annotationKey)
	)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      "large-annotation-pod",
		},
	}

	for _, count := range []int{10, 100, 1000} {
		t.Run(fmt.Sprintf("unique_missing_services_%d", count), func(t *testing.T) {
			mapper := newHeapMeasurementMapper()
			goruntime.GC()
			debug.FreeOSMemory()
			var before goruntime.MemStats
			goruntime.ReadMemStats(&before)

			for i := 0; i < count; i++ {
				serviceName := fmt.Sprintf("missing-%08d", i)
				if len(serviceName) > 63 {
					t.Fatalf("generated Service name exceeds DNS label limit: %q", serviceName)
				}
				paddingLength := annotationValueB - len(serviceName) - 1
				userAnnotation := serviceName + "," + strings.Repeat("x", paddingLength)
				if len(annotationKey)+len(userAnnotation) != maxAnnotationB {
					t.Fatalf("annotation size mismatch: key=%d value=%d", len(annotationKey), len(userAnnotation))
				}

				requestNamespace := strings.Clone(namespace)
				pcrName := fmt.Sprintf("pcr-%08d", i)
				if err := recordFirstMissingFromUserAnnotation(
					t, mapper, requestNamespace, pcrName, userAnnotation, pod,
				); err != nil {
					t.Fatalf("map missing Service %d: %v", i, err)
				}
				// userAnnotation must go out of scope on the next iteration.
				// The map key is the only intended long-lived reference to it.
			}

			goruntime.GC()
			debug.FreeOSMemory()
			var after goruntime.MemStats
			goruntime.ReadMemStats(&after)

			refs := 0
			for _, pcrKeys := range mapper.missingServices {
				refs += len(pcrKeys)
			}
			if refs != count || len(mapper.missingServices) != count {
				t.Fatalf("expected %d retained references and keys, got refs=%d keys=%d", count, refs, len(mapper.missingServices))
			}

			delta := int64(after.HeapAlloc) - int64(before.HeapAlloc)
			bytesPerRef := float64(delta) / float64(count)
			t.Logf(
				"HEAP_ANNOTATION_RETENTION refs=%d map_keys=%d annotation_bytes=%d retained_heap_delta=%d bytes_per_reference=%.2f",
				refs, len(mapper.missingServices), maxAnnotationB, delta, bytesPerRef,
			)
			// Allow runtime/map overhead and allocator variation, but require
			// evidence that most of each annotation backing string is retained.
			if bytesPerRef < float64(annotationValueB)*0.90 {
				t.Fatalf("expected near-full annotation backing retention; got %.2f bytes/ref, value size=%d", bytesPerRef, annotationValueB)
			}
			goruntime.KeepAlive(mapper)
		})
	}
}


// TestMissingServiceIndexSameKeyOnlyRetainsOneAnnotationBackingString
// distinguishes recurring PCRs for one Service from requests using unique
// missing Service names. Go map assignment to an existing equal key retains
// the original key; later annotation backing strings are not retained by the
// map key, although each PCR name is appended to the value slice.
func TestMissingServiceIndexSameKeyOnlyRetainsOneAnnotationBackingString(t *testing.T) {
	const (
		namespace      = "tenant"
		annotationKey  = "kubernetes.io/service-names"
		maxAnnotationB = 256 * (1 << 10)
		valueBytes      = maxAnnotationB - len(annotationKey)
		iterations      = 1000
		serviceName     = "missing-shared-service"
	)

	mapper := newHeapMeasurementMapper()
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      "repeated-missing-service-pod",
		},
	}

	goruntime.GC()
	debug.FreeOSMemory()
	var before goruntime.MemStats
	goruntime.ReadMemStats(&before)

	for i := 0; i < iterations; i++ {
		value := serviceName + "," + strings.Repeat("x", valueBytes-len(serviceName)-1)
		requestNamespace := strings.Clone(namespace)
		pcrName := fmt.Sprintf("pcr-%08d", i)
		if err := recordFirstMissingFromUserAnnotation(
			t, mapper, requestNamespace, pcrName, value, pod,
		); err != nil {
			t.Fatalf("map repeated missing Service at iteration %d: %v", i, err)
		}
	}

	goruntime.GC()
	debug.FreeOSMemory()
	var after goruntime.MemStats
	goruntime.ReadMemStats(&after)

	refs := 0
	for _, pcrKeys := range mapper.missingServices {
		refs += len(pcrKeys)
	}
	if len(mapper.missingServices) != 1 || refs != iterations {
		t.Fatalf("expected one key and %d PCR references, got keys=%d refs=%d", iterations, len(mapper.missingServices), refs)
	}
	delta := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	if delta > 1<<20 {
		t.Fatalf("same-key workload retained more than one large annotation: heap delta=%d bytes", delta)
	}
	t.Logf(
		"HEAP_SAME_KEY_ANNOTATION_RETENTION refs=%d map_keys=%d annotation_bytes=%d retained_heap_delta=%d",
		refs, len(mapper.missingServices), maxAnnotationB, delta,
	)
	goruntime.KeepAlive(mapper)
}


// TestExistingServiceWithoutMatchingSelectorAlsoPopulatesMissingIndex shows
// that the reverse index is also populated for ServiceNotMatched, not only
// ServiceNotFound. A pre-existing Service with no selector produces a
// non-fatal event and is placed in the same index.
func TestExistingServiceWithoutMatchingSelectorAlsoPopulatesMissingIndex(t *testing.T) {
	const namespace = "tenant"
	const serviceName = "selectorless-service"

	indexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{
		cache.NamespaceIndex: cache.MetaNamespaceIndexFunc,
	})
	if err := indexer.Add(&corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: serviceName},
		Spec:       corev1.ServiceSpec{}, // no selector
	}); err != nil {
		t.Fatal(err)
	}
	mapper := NewKubeServiceCATemplateMapper(
		noRecordServiceGetter{},
		nil,
		corev1listers.NewServiceLister(indexer),
		"cluster.local",
	)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      "does-not-match",
			Labels:    map[string]string{"app": "different"},
		},
	}
	pcr := newPCRBuilder(t, namespace).
		WithSigner("kubernetes.io/service-serving").
		WithServices(serviceName).
		B()
	pcr.Name = "pcr-selectorless"
	_, event, err := mapper.MapPodCertRequestToX509Template(context.Background(), pcr, pod)
	if err != nil {
		t.Fatal(err)
	}
	if event == nil || event.Reason != serviceLabelsNotMatchedReason {
		t.Fatalf("expected %q event, got %#v", serviceLabelsNotMatchedReason, event)
	}
	key := types.NamespacedName{Namespace: namespace, Name: serviceName}
	if got := len(mapper.missingServices[key]); got != 1 {
		t.Fatalf("expected one indexed reference for pre-existing selectorless Service, got %d", got)
	}
	t.Log("PROOF: pre-existing Service with no matching selector also enters missingServices")
}


// blockingServiceGetter returns a Service client whose first GET waits for an
// explicit release. It lets the concurrency test observe the production
// mapper's lock scope without relying on network timing.
type blockingServiceGetter struct {
	entered chan struct{}
	release chan struct{}
}

func (g blockingServiceGetter) Services(string) corev1clients.ServiceInterface {
	return blockingServiceClient{entered: g.entered, release: g.release}
}

type blockingServiceClient struct {
	corev1clients.ServiceInterface
	entered chan struct{}
	release chan struct{}
}

func (c blockingServiceClient) Get(ctx context.Context, name string, _ metav1.GetOptions) (*corev1.Service, error) {
	c.entered <- struct{}{}
	select {
	case <-c.release:
		return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "services"}, name)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// TestMissingServiceAPIGETBlocksUnrelatedCachedServiceLookup proves that the
// mapper's global missingServices write lock is held across the live API GET.
// Even a different request for a Service already present in the informer cache
// cannot finish while an unrelated missing-Service GET is stalled.
func TestMissingServiceAPIGETBlocksUnrelatedCachedServiceLookup(t *testing.T) {
	const namespace = "tenant"

	indexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{
		cache.NamespaceIndex: cache.MetaNamespaceIndexFunc,
	})
	if err := indexer.Add(&corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "valid-service"},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{"app": "good"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	mapper := NewKubeServiceCATemplateMapper(
		blockingServiceGetter{entered: entered, release: release},
		nil,
		corev1listers.NewServiceLister(indexer),
		"cluster.local",
	)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      "good-pod",
			Labels:    map[string]string{"app": "good"},
		},
	}

	missingPCR := newPCRBuilder(t, namespace).
		WithSigner("kubernetes.io/service-serving").
		WithServices("never-created-service").
		B()
	missingPCR.Name = "pcr-missing"
	firstDone := make(chan error, 1)
	go func() {
		_, event, err := mapper.MapPodCertRequestToX509Template(context.Background(), missingPCR, pod)
		if err == nil && (event == nil || event.Reason != refServiceNotFoundReason) {
			err = fmt.Errorf("expected %q event from missing-Service request, got %#v", refServiceNotFoundReason, event)
		}
		firstDone <- err
	}()

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("missing-Service lookup did not enter the live API GET")
	}

	validPCR := newPCRBuilder(t, namespace).
		WithSigner("kubernetes.io/service-serving").
		WithServices("valid-service").
		B()
	validPCR.Name = "pcr-valid"
	secondDone := make(chan error, 1)
	go func() {
		_, event, err := mapper.MapPodCertRequestToX509Template(context.Background(), validPCR, pod)
		if err == nil && event != nil {
			err = fmt.Errorf("valid Service unexpectedly produced signing error: %#v", event)
		}
		secondDone <- err
	}()

	select {
	case err := <-secondDone:
		close(release)
		t.Fatalf("cached valid-Service lookup completed while unrelated API GET held mapper lock: %v", err)
	case <-time.After(150 * time.Millisecond):
		// Expected: the second request is blocked on missingServicesLock.
	}

	close(release)
	select {
	case err := <-firstDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("missing-Service request did not finish after releasing the GET")
	}
	select {
	case err := <-secondDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cached valid-Service request did not finish after lock release")
	}

	t.Log("PROOF: an unrelated missing-Service API GET holds the global mapper lock and blocks a valid cached-Service request")
}
