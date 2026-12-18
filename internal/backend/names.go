package backend

import (
	"fmt"

	"github.com/sandialabs/abox/internal/pfvalidate"
)

// ValidateInstanceNameFor applies backend-specific instance-name rules on top of
// validation.ValidateInstanceName. Backends that enforce egress through pf
// (PfProviderSetter: vfkit, and vmware on macOS) name a pf anchor after the
// instance, and pf anchor names forbid '_'; without this check such a name
// passes create and only fails later, when the first egress rules are loaded.
func ValidateInstanceNameFor(be Backend, name string) error {
	if _, pf := be.(PfProviderSetter); pf {
		if err := pfvalidate.ValidateInstanceName(name); err != nil {
			return fmt.Errorf("the %s backend names pf anchors after the instance: %w", be.Name(), err)
		}
	}
	return nil
}
