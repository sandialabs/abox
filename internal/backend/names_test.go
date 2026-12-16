package backend_test

import (
	"testing"

	"github.com/sandialabs/abox/internal/backend"
	"github.com/sandialabs/abox/internal/backend/mock"
)

// pfBackend is a mock backend that enforces egress through pf.
type pfBackend struct{ *mock.Backend }

func (pfBackend) SetPfProvider(backend.PfEnforcerProvider) {}

func TestValidateInstanceNameFor(t *testing.T) {
	plain := &mock.Backend{}
	pf := pfBackend{&mock.Backend{}}

	if err := backend.ValidateInstanceNameFor(plain, "my_vm"); err != nil {
		t.Errorf("non-pf backend rejected an underscore name: %v", err)
	}
	if err := backend.ValidateInstanceNameFor(pf, "my_vm"); err == nil {
		t.Error("pf backend accepted an underscore name its anchors cannot hold")
	}
	if err := backend.ValidateInstanceNameFor(pf, "my-vm"); err != nil {
		t.Errorf("pf backend rejected a valid name: %v", err)
	}
}
