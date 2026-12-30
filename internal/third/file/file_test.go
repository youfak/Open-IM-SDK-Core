//go:build !(js && wasm)

package file

import "testing"

// TestUpload uploads a file end to end against a local HTTP server.
//
// The upstream version of this test used the hard-coded path
// "C:\Users\openIM\Desktop\protoc.zip", a hard-coded JWT and the public
// OpenIM deployment at http://203.56.175.233:10002, so it could not run in CI
// and it sent real bytes to a third-party host. It now reuses the local
// multipart fixture that the other tests in this package already provide.
func TestUpload(t *testing.T) {
	const partSize = int64(8192)
	const size = int64(5*8192 + 17)

	f := newMultipartFixture(t, partSize, size)
	cb := &multipartCallback{t: t, parts: make(map[int]int)}
	for range len(f.sizes) {
		f.release <- struct{}{}
	}

	resp, err := f.uploader.UploadFile(f.ctx, f.request, cb)
	if err != nil {
		t.Fatal(err)
	}
	if resp.URL != "https://example.com/multipart" {
		t.Fatalf("unexpected completion URL: %s", resp.URL)
	}
	if cb.progress != size {
		t.Errorf("final progress %d, want %d", cb.progress, size)
	}
	for i := range f.sizes {
		if cb.parts[i] != 1 {
			t.Errorf("part %d callbacks: %d, want 1", i, cb.parts[i])
		}
	}
	f.mu.Lock()
	completed := f.completed
	f.mu.Unlock()
	if completed != 1 {
		t.Errorf("completion calls: %d, want 1", completed)
	}
}
