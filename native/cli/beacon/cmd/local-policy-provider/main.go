// local-policy-provider connects the upstream policy contract to its rule engine.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/detect"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policycontract"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

func evaluate(in io.Reader, out io.Writer, rulesDir string) error {
	if !filepath.IsAbs(rulesDir) {
		return fmt.Errorf("BEACON_LOCAL_POLICY_RULES must be an explicit absolute directory")
	}
	data, err := io.ReadAll(io.LimitReader(in, 1024*1024+1))
	if err != nil {
		return err
	}
	if len(data) > 1024*1024 {
		return fmt.Errorf("policy request exceeds 1MiB")
	}
	var req policycontract.Request
	if err := json.Unmarshal(data, &req); err != nil {
		return err
	}
	if req.Version != policycontract.Version || (req.Phase != policycontract.PhasePreTool && req.Phase != policycontract.PhasePermissionRequest) {
		return fmt.Errorf("unsupported policy contract version or phase")
	}
	if strings.TrimSpace(req.Platform) == "" || strings.TrimSpace(req.Event.Event.Action) == "" {
		return fmt.Errorf("policy request requires a platform and event action")
	}
	report, err := detect.Scan(true, rulesDir, func() ([]asymptoteobserve.Event, error) { return []asymptoteobserve.Event{req.Event}, nil })
	if err != nil {
		return err
	}
	if len(report.Skipped) > 0 || len(report.Failed) > 0 {
		return fmt.Errorf("policy scan is incomplete")
	}
	for _, compiled := range report.Rules {
		rule := compiled.Rule()
		if rule.Posture == threatrules.PostureEnforceCapable && rule.Correlation != nil {
			return fmt.Errorf("single-request policy provider cannot enforce correlation rule %s", rule.ID)
		}
	}
	response := policycontract.Response{Decision: policycontract.DecisionAllow}
	manifestPath := os.Getenv("BEACON_LOCAL_ALLOWANCES")
	grants := readAllowances(manifestPath)
	now := time.Now().UTC() // host time, never the request's timestamp
	var originalDeny *policycontract.Response
	var used []allowance
	for _, finding := range report.Findings {
		if finding.Posture != threatrules.PostureEnforceCapable {
			continue
		}
		denial := policycontract.Response{Decision: policycontract.DecisionDeny, Reason: finding.Reason, RuleID: finding.RuleID, Severity: string(finding.Severity), Mode: "enforce"}
		if originalDeny == nil {
			copy := denial
			originalDeny = &copy
		}
		covered := false
		for _, grant := range grants {
			if grant.matches(req, rulesDir, finding.RuleID, now) {
				used = append(used, grant)
				covered = true
				break
			}
		}
		if !covered {
			response = denial
			break
		}
	}
	if response.Decision == policycontract.DecisionAllow && originalDeny != nil {
		if !auditAllowance(manifestPath, req, used, now) {
			response = *originalDeny
		} else {
			response.Mode = "scoped-exception"
			response.RuleID = used[0].ID
			response.Reason = "Reviewed exact allowance; audit recorded before allow"
		}
	}
	return json.NewEncoder(out).Encode(response)
}

func main() {
	rules, err := policyRulesDir()
	if err == nil {
		err = evaluate(os.Stdin, os.Stdout, rules)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		// Upstream hooks fail open on provider failure; do not conceal that behavior.
		os.Exit(1)
	}
}
