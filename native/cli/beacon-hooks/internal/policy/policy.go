// Package policy is the hook-side client for the Beacon policy seam. It consults
// an external provider named by BEACON_POLICY_PROVIDER for an allow/deny decision
// on an imminent tool call. It contains no enforcement decision logic of its own —
// it only asks and honors.
//
// The client is inert when no provider is configured, and fail-open on every
// error path (missing provider, marshal failure, exec failure, timeout, non-zero
// exit, malformed output), so the open Beacon build never blocks a tool call by
// default.
package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policycontract"
)

// ProviderEnv names the executable consulted for policy decisions. When unset or
// empty, the seam is disabled.
const ProviderEnv = "BEACON_POLICY_PROVIDER"

// Timeout bounds how long a hook waits for a provider decision before failing
// open. It is a package variable so tests can shorten it.
var Timeout = 2 * time.Second

// execCommandContext is overridable in tests.
var execCommandContext = exec.CommandContext

// Request carries everything the client needs to consult the provider.
type Request struct {
	Phase    policycontract.Phase
	Platform string
	Event    asymptoteobserve.Event
}

// FailureModeEnv selects what a provider failure means. Only the explicit value
// "deny" changes behavior: failures then deny instead of failing open. Unset or
// any other value keeps the default fail-open behavior.
const FailureModeEnv = "BEACON_POLICY_FAILURE_MODE"

// FailureRuleID is the rule id carried by a denial caused by a provider failure
// in strict mode, so it is distinguishable from a provider's own deny.
const FailureRuleID = "policy-provider-failure"

// Strict reports whether BEACON_POLICY_FAILURE_MODE is explicitly "deny".
func Strict() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv(FailureModeEnv)), "deny")
}

// Enabled reports whether the seam must be consulted: a provider is configured,
// or strict mode is on (where a missing provider is itself a denial). Hooks use
// this to skip all candidate-building work on the default (no-provider) path.
func Enabled() bool {
	return strings.TrimSpace(os.Getenv(ProviderEnv)) != "" || Strict()
}

// Evaluate consults the configured provider and returns its response. By default
// it is fail-open: on any error or when no provider is configured it returns an
// allow response. With BEACON_POLICY_FAILURE_MODE=deny every failure (missing
// provider, marshal error, exec failure, timeout, bad/empty/invalid decision)
// returns a deny response instead. Normal allow and deny answers are unchanged.
func Evaluate(ctx context.Context, req Request) policycontract.Response {
	allow := policycontract.Response{Decision: policycontract.DecisionAllow}
	strict := Strict()
	failure := func(reason string) policycontract.Response {
		if !strict {
			return allow
		}
		return policycontract.Response{
			Decision: policycontract.DecisionDeny,
			Reason:   "Policy provider failure (strict mode): " + reason,
			RuleID:   FailureRuleID,
			Severity: "high",
			Mode:     "enforce",
		}
	}

	provider := strings.TrimSpace(os.Getenv(ProviderEnv))
	if provider == "" {
		return failure("no provider configured")
	}

	payload, err := json.Marshal(policycontract.Request{
		Version:  policycontract.Version,
		Phase:    req.Phase,
		Platform: req.Platform,
		Event:    req.Event,
	})
	if err != nil {
		return failure("request marshal error")
	}

	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()

	cmd := execCommandContext(ctx, provider)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return failure("provider execution failed or timed out")
	}

	var resp policycontract.Response
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &resp); err != nil {
		return failure("malformed or empty provider response")
	}
	if resp.Denied() {
		return resp
	}
	if strict && resp.Decision != policycontract.DecisionAllow {
		return failure("invalid provider decision")
	}
	return allow
}
