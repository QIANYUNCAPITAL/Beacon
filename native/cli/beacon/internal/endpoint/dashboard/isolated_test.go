package dashboard

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/inventory"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
)

func TestIsolatedDashboardDoesNotDiscoverMachine(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	oldStatus, oldScan := getEndpointStatus, scanInventory
	t.Cleanup(func() { getEndpointStatus, scanInventory = oldStatus, oldScan })
	getEndpointStatus = func(bool, string) lifecycle.Status { panic("unexpected machine discovery") }
	scanInventory = func(inventory.Options) inventory.Result { panic("unexpected inventory scan") }
	h, err := Handler(Options{UserMode: true, Isolated: true, LogPath: filepath.Join(home, "runtime.jsonl")})
	if err != nil {
		t.Fatal(err)
	}
	for path, code := range map[string]int{"/api/status": 200, "/api/inventory": 403, "/api/events": 200} {
		response := httptest.NewRecorder()
		h.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != code {
			t.Fatalf("%s: %d: %s", path, response.Code, response.Body.String())
		}
		if path == "/api/status" && !strings.Contains(response.Body.String(), `"isolated":true`) {
			t.Fatal(response.Body.String())
		}
	}
}

func TestIsolatedDashboardRequiresExplicitUserLog(t *testing.T) {
	for _, opts := range []Options{{Isolated: true, UserMode: true}, {Isolated: true, LogPath: "/tmp/runtime.jsonl"}} {
		if _, err := Handler(opts); err == nil {
			t.Fatal("accepted implicit or system log")
		}
	}
}
