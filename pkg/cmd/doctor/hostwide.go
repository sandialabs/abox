package doctor

import (
	"fmt"
	"sort"
	"strings"

	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/pkg/cmd/checkdeps"
)

// checkRequiredTools verifies every tool the instance's backend and the common
// workflows need, delegating to check-deps so there is exactly one probing
// implementation (CheckTools knows the off-PATH platform resolvers). Missing
// optional tools are ignored here: doctor is instance triage, `abox check-deps`
// is the detailed dependency view.
func checkRequiredTools(st *runState) CheckResult {
	statuses := checkdeps.CheckTools(st.be.Name())
	return requiredToolsResult(checkdeps.MissingRequired(statuses), checkdeps.UnsatisfiedAlternatives())
}

// requiredToolsResult grades the tool probe outcome. Pure for testability.
func requiredToolsResult(missing, unsatisfiedGroups []string) CheckResult {
	result := CheckResult{Name: CheckNameRequiredTools}
	var parts []string
	if len(missing) > 0 {
		parts = append(parts, "missing: "+strings.Join(missing, ", "))
	}
	parts = append(parts, unsatisfiedGroups...)
	if len(parts) > 0 {
		result.Details = strings.Join(parts, "; ")
		result.Hint = "run `abox check-deps` for install instructions"
		return result
	}
	result.Passed = true
	result.Details = "all required tools present"
	return result
}

// checkSubnetUniqueness flags two instances configured on the same subnet. Per-
// instance firewall anchors and DNS redirects are keyed on the subnet, so a
// duplicate cross-wires both instances' traffic even though each instance looks
// healthy in isolation. config.UsedInstanceSubnets deliberately dedupes, so the
// map is rebuilt here.
func checkSubnetUniqueness(st *runState) CheckResult {
	result := CheckResult{Name: CheckNameSubnetUnique}

	if st.instNamesErr != nil {
		result.Skipped = true
		result.Details = "cannot list instances: " + st.instNamesErr.Error()
		return result
	}

	subnets := make(map[string]string, len(st.instNames))
	for _, name := range st.instNames {
		inst, _, err := config.Load(name)
		if err != nil || inst.Subnet == "" {
			// Tolerate unreadable configs, mirroring UsedInstanceSubnets.
			continue
		}
		subnets[name] = inst.Subnet
	}

	dups := duplicateSubnets(subnets)
	if len(dups) == 0 {
		result.Passed = true
		return result
	}

	var lines []string
	for subnet, holders := range dups {
		sort.Strings(holders)
		lines = append(lines, fmt.Sprintf("%s claimed by %s", subnet, strings.Join(holders, ", ")))
	}
	sort.Strings(lines)
	result.Details = strings.Join(lines, "; ")
	result.Hint = "two instances sharing a subnet cross-wire DNS redirects and firewall rules; recreate one with a different --subnet"
	return result
}

// duplicateSubnets returns subnet -> instance names for every subnet claimed by
// more than one instance. Pure for testability.
func duplicateSubnets(instSubnets map[string]string) map[string][]string {
	bySubnet := make(map[string][]string)
	for name, subnet := range instSubnets {
		bySubnet[subnet] = append(bySubnet[subnet], name)
	}
	dups := make(map[string][]string)
	for subnet, holders := range bySubnet {
		if len(holders) > 1 {
			dups[subnet] = holders
		}
	}
	return dups
}
