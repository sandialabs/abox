package tui

import "testing"

func TestHoldDisabled(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want bool
	}{
		{"unset", nil, false},
		{"CI set", map[string]string{"CI": "true"}, true},
		{"CI empty", map[string]string{"CI": ""}, false},
		{"hold 0", map[string]string{EnvTUIHold: "0"}, true},
		{"hold false", map[string]string{EnvTUIHold: "false"}, true},
		{"hold NO", map[string]string{EnvTUIHold: " NO "}, true},
		{"hold 1", map[string]string{EnvTUIHold: "1"}, false},
		{"hold garbage", map[string]string{EnvTUIHold: "maybe"}, false},
		{"CI overrides hold 1", map[string]string{"CI": "1", EnvTUIHold: "1"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			getenv := func(k string) string { return tt.env[k] }
			if got := holdDisabled(getenv); got != tt.want {
				t.Errorf("holdDisabled(%v) = %v, want %v", tt.env, got, tt.want)
			}
		})
	}
}
