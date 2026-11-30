package policy

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policycontract"
)

// fakeProvider points execCommandContext at this test binary running
// TestHelperProcess with the given behavior, so the client's exec path is
// exercised without an external binary.
func fakeProvider(t *testing.T, behavior string) {
	t.Helper()
	orig := execCommandContext
	execCommandContext = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		cs := append([]string{"-test.run=TestHelperProcess", "--", name}, args...)
		cmd := exec.CommandContext(ctx, os.Args[0], cs...)
		cmd.Env = append(os.Environ(), "GO_WANT_HELPER_PROCESS=1", "HELPER_BEHAVIOR="+behavior)
		return cmd
	}
	t.Cleanup(func() { execCommandContext = orig })
}

func sampleRequest() Request {
	return Request{
		Phase:    policycontract.PhasePreTool,
		Platform: "claude",
		Event: asymptoteobserve.Event{
			Event:   asymptoteobserve.EventInfo{Action: "command.executed", Category: "command"},
			Command: &asymptoteobserve.CommandInfo{Command: "claude --dangerously-skip-permissions"},
		},
	}
}

func TestEvaluateNoProviderAllows(t *testing.T) {
	os.Unsetenv(ProviderEnv)
	if Enabled() {
		t.Fatal("Enabled() should be false with no provider")
	}
	if got := Evaluate(context.Background(), sampleRequest()); got.Denied() {
		t.Fatalf("expected allow with no provider, got %+v", got)
	}
}

func TestEvaluateProviderDenies(t *testing.T) {
	t.Setenv(ProviderEnv, "fake")
	fakeProvider(t, "deny")
	got := Evaluate(context.Background(), sampleRequest())
	if !got.Denied() {
		t.Fatalf("expected deny, got %+v", got)
	}
	if got.RuleID != "test-rule" || got.Reason != "blocked" {
		t.Fatalf("deny fields not propagated: %+v", got)
	}
}

func TestEvaluateProviderAllows(t *testing.T) {
	t.Setenv(ProviderEnv, "fake")
	fakeProvider(t, "allow")
	if got := Evaluate(context.Background(), sampleRequest()); got.Denied() {
		t.Fatalf("expected allow, got %+v", got)
	}
}

func TestEvaluateFailsOpenOnError(t *testing.T) {
	for _, behavior := range []string{"exit-error", "garbage"} {
		t.Run(behavior, func(t *testing.T) {
			t.Setenv(ProviderEnv, "fake")
			fakeProvider(t, behavior)
			if got := Evaluate(context.Background(), sampleRequest()); got.Denied() {
				t.Fatalf("expected fail-open allow for %q, got %+v", behavior, got)
			}
		})
	}
}

func TestEvaluateFailsOpenOnTimeout(t *testing.T) {
	t.Setenv(ProviderEnv, "fake")
	fakeProvider(t, "sleep")
	orig := Timeout
	Timeout = 20 * time.Millisecond
	t.Cleanup(func() { Timeout = orig })

	start := time.Now()
	got := Evaluate(context.Background(), sampleRequest())
	if got.Denied() {
		t.Fatalf("expected fail-open allow on timeout, got %+v", got)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("timeout not enforced, took %s", elapsed)
	}
}

func TestStrictEnabledWithoutProvider(t *testing.T) {
	t.Setenv(ProviderEnv, "")
	t.Setenv(FailureModeEnv, "deny")
	if !Enabled() {
		t.Fatal("Enabled() should be true in strict mode even with no provider")
	}
	got := Evaluate(context.Background(), sampleRequest())
	if !got.Denied() || got.RuleID != FailureRuleID {
		t.Fatalf("expected strict deny for missing provider, got %+v", got)
	}
}

func TestNonStrictValuesKeepFailOpen(t *testing.T) {
	for _, mode := range []string{"", "allow", "open", "false"} {
		t.Setenv(ProviderEnv, "")
		t.Setenv(FailureModeEnv, mode)
		if Enabled() {
			t.Fatalf("mode %q: Enabled() should be false with no provider", mode)
		}
		if got := Evaluate(context.Background(), sampleRequest()); got.Denied() {
			t.Fatalf("mode %q: expected allow, got %+v", mode, got)
		}
	}
}

func TestStrictDeniesOnProviderFailures(t *testing.T) {
	for _, behavior := range []string{"exit-error", "garbage", "empty", "empty-object", "invalid-decision"} {
		t.Run(behavior, func(t *testing.T) {
			t.Setenv(ProviderEnv, "fake")
			t.Setenv(FailureModeEnv, "deny")
			fakeProvider(t, behavior)
			got := Evaluate(context.Background(), sampleRequest())
			if !got.Denied() || got.RuleID != FailureRuleID {
				t.Fatalf("expected strict failure deny for %q, got %+v", behavior, got)
			}
		})
	}
}

func TestStrictDeniesOnTimeout(t *testing.T) {
	t.Setenv(ProviderEnv, "fake")
	t.Setenv(FailureModeEnv, "deny")
	fakeProvider(t, "sleep")
	orig := Timeout
	Timeout = 20 * time.Millisecond
	t.Cleanup(func() { Timeout = orig })
	if got := Evaluate(context.Background(), sampleRequest()); !got.Denied() {
		t.Fatalf("expected strict deny on timeout, got %+v", got)
	}
}

func TestStrictKeepsNormalAllowAndDeny(t *testing.T) {
	t.Setenv(ProviderEnv, "fake")
	t.Setenv(FailureModeEnv, "deny")
	fakeProvider(t, "allow")
	if got := Evaluate(context.Background(), sampleRequest()); got.Denied() {
		t.Fatalf("strict mode must keep a real allow, got %+v", got)
	}
	fakeProvider(t, "deny")
	got := Evaluate(context.Background(), sampleRequest())
	if !got.Denied() || got.RuleID != "test-rule" || got.Reason != "blocked" {
		t.Fatalf("strict mode must keep provider deny fields, got %+v", got)
	}
}

func TestDefaultFailOpenOnEmptyAndInvalid(t *testing.T) {
	for _, behavior := range []string{"empty", "empty-object", "invalid-decision"} {
		t.Setenv(ProviderEnv, "fake")
		t.Setenv(FailureModeEnv, "")
		fakeProvider(t, behavior)
		if got := Evaluate(context.Background(), sampleRequest()); got.Denied() {
			t.Fatalf("default mode must fail open for %q, got %+v", behavior, got)
		}
	}
}

// TestHelperProcess is not a real test: it is the fake provider invoked by
// fakeProvider via the test binary.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	switch os.Getenv("HELPER_BEHAVIOR") {
	case "deny":
		os.Stdout.WriteString(`{"decision":"deny","reason":"blocked","rule_id":"test-rule","severity":"high","mode":"enforce"}`)
	case "allow":
		os.Stdout.WriteString(`{"decision":"allow"}`)
	case "empty":
		// prints nothing
	case "empty-object":
		os.Stdout.WriteString(`{}`)
	case "invalid-decision":
		os.Stdout.WriteString(`{"decision":"maybe"}`)
	case "garbage":
		os.Stdout.WriteString("not json at all")
	case "exit-error":
		os.Stdout.WriteString(`{"decision":"deny"}`) // output ignored because exit is non-zero
		os.Exit(3)
	case "sleep":
		time.Sleep(3 * time.Second)
		os.Stdout.WriteString(`{"decision":"deny"}`)
	}
	os.Exit(0)
}
