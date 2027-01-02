package api

import "testing"

func TestLifecycleListTombstonesRoute(t *testing.T) {
	if got := LifecycleListTombstones.Route(); got != "/lifecycle/list_tombstones" {
		t.Fatalf("route = %q, want /lifecycle/list_tombstones", got)
	}
}
