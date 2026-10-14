package virsh

import (
	"errors"
	"slices"
	"testing"
)

func TestConnectionOK(t *testing.T) {
	cleanup := setupMock(func(_ string, args ...string) (string, error) {
		if !slices.Contains(args, "version") {
			t.Fatalf("unexpected args: %v", args)
		}
		return "Compiled against library: libvirt 10.0.0\n", nil
	})
	defer cleanup()

	if err := ConnectionOK(); err != nil {
		t.Fatalf("ConnectionOK() = %v, want nil", err)
	}
}

func TestConnectionOK_Error(t *testing.T) {
	cleanup := setupMock(func(string, ...string) (string, error) {
		return "", errors.New("failed to connect to the hypervisor")
	})
	defer cleanup()

	if err := ConnectionOK(); err == nil {
		t.Fatal("ConnectionOK() = nil, want error when the daemon is unreachable")
	}
}

func TestAllNetworkNames(t *testing.T) {
	cleanup := setupMock(func(_ string, args ...string) (string, error) {
		if !slices.Contains(args, "net-list") {
			t.Fatalf("unexpected args: %v", args)
		}
		return "abox-dev\n\ndefault\n abox-test \n", nil
	})
	defer cleanup()

	names, err := AllNetworkNames()
	if err != nil {
		t.Fatalf("AllNetworkNames() error: %v", err)
	}
	want := []string{"abox-dev", "default", "abox-test"}
	if !slices.Equal(names, want) {
		t.Fatalf("AllNetworkNames() = %v, want %v", names, want)
	}
}

func TestAllDomainNames_Empty(t *testing.T) {
	cleanup := setupMock(func(string, ...string) (string, error) {
		return "\n\n", nil
	})
	defer cleanup()

	names, err := AllDomainNames()
	if err != nil {
		t.Fatalf("AllDomainNames() error: %v", err)
	}
	if len(names) != 0 {
		t.Fatalf("AllDomainNames() = %v, want empty", names)
	}
}
