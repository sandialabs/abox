// Package iptables runs the lifecycle of a dedicated iptables chain: create
// and fill it, reach it by one jump from a built-in chain, check that it is
// complete, and remove it again.
//
// It holds mechanism only. Which rules go in a chain, who may ask for them and
// how the commands are executed are the caller's: a Family is handed the
// functions that run iptables, so this package never executes anything itself.
// The privilege helper is the one caller, and supplies functions that run the
// resolved binary as root.
package iptables

import (
	"bytes"
	"fmt"
)

// Family is one address family's commands (iptables or ip6tables).
type Family struct {
	// Name is the binary's name, for error messages.
	Name string
	// Run runs a command that changes rules and returns its combined output.
	Run func(args ...string) ([]byte, error)
	// Check runs a -C probe and reports whether the rule exists.
	Check func(args ...string) bool
	// List runs a -S listing. It fails when the listed chain does not exist.
	List func(args ...string) ([]byte, error)
}

// Chain is a dedicated chain and the jump that reaches it: packets arriving on
// Iface are sent from the built-in chain Parent to the chain Name.
type Chain struct {
	// Table is the table the chain lives in; empty means filter.
	Table  string
	Name   string
	Parent string
	Iface  string
}

// Args prefixes an argument vector with the lock wait and, outside the filter
// table, the table.
func (c Chain) Args(args ...string) []string {
	prefix := []string{"-w"}
	if c.Table != "" {
		prefix = append(prefix, "-t", c.Table)
	}
	return append(prefix, args...)
}

// RuleArgs builds the command for one rule of the chain. verb is -A, -C or -D;
// rule is the rule without the verb and chain name.
func (c Chain) RuleArgs(verb string, rule []string) []string {
	return c.Args(append([]string{verb, c.Name}, rule...)...)
}

// JumpArgs builds the command for the jump from Parent. verb is -C, -D or -I;
// -I inserts at position 1, the top of Parent.
func (c Chain) JumpArgs(verb string) []string {
	args := []string{verb, c.Parent}
	if verb == "-I" {
		args = append(args, "1")
	}
	return c.Args(append(args, "-i", c.Iface, "-j", c.Name)...)
}

// where names the chain's place for error messages, e.g. "mangle INPUT".
func (c Chain) where() string {
	if c.Table == "" {
		return c.Parent
	}
	return c.Table + " " + c.Parent
}

// Build (re)creates the chain with exactly the given rules, in order, and makes
// sure one jump to it exists. The jump goes in last, so a new chain is never
// reachable half-built, and an existing jump is left where it is, so repeated
// builds do not stack jumps.
func (f Family) Build(c Chain, rules [][]string) error {
	if out, err := f.Run(c.Args("-N", c.Name)...); err != nil {
		// -N fails when the chain exists; a listing tells that from a real failure.
		if _, lerr := f.List(c.Args("-S", c.Name)...); lerr != nil {
			return f.failed("create "+c.where()+" chain", out, err)
		}
	}
	if out, err := f.Run(c.Args("-F", c.Name)...); err != nil {
		return f.failed("flush "+c.where()+" chain", out, err)
	}
	for _, rule := range rules {
		if out, err := f.Run(c.RuleArgs("-A", rule)...); err != nil {
			return f.failed("append to "+c.where()+" chain", out, err)
		}
	}
	return f.EnsureJump(c)
}

// EnsureJump inserts the jump at the top of Parent unless one already exists.
func (f Family) EnsureJump(c Chain) error {
	if f.Check(c.JumpArgs("-C")...) {
		return nil
	}
	if out, err := f.Run(c.JumpArgs("-I")...); err != nil {
		return f.failed("insert "+c.where()+" jump", out, err)
	}
	return nil
}

// Applied reports whether the jump and every one of the given rules exist. It
// does not look at where in Parent the jump sits.
func (f Family) Applied(c Chain, rules [][]string) bool {
	if !f.Check(c.JumpArgs("-C")...) {
		return false
	}
	for _, rule := range rules {
		if !f.Check(c.RuleArgs("-C", rule)...) {
			return false
		}
	}
	return true
}

// Remove deletes every jump to the chain, then the chain itself. A missing
// jump or chain counts as done. At most maxJumps jumps are deleted; truncated
// reports that jumps were still present after that many, in which case deleting
// the chain fails and err says so.
//
// Only the jump is ever deleted from Parent, by its exact form, so no rule the
// operator put there can be removed.
func (f Family) Remove(c Chain, maxJumps int) (truncated bool, err error) {
	truncated = true
	for range maxJumps {
		if !f.Check(c.JumpArgs("-C")...) {
			truncated = false
			break
		}
		if out, err := f.Run(c.JumpArgs("-D")...); err != nil {
			return false, f.failed("delete "+c.where()+" jump for "+c.Iface, out, err)
		}
	}
	if _, err := f.List(c.Args("-S", c.Name)...); err != nil {
		return truncated, nil //nolint:nilerr // a missing chain is success (nothing to delete)
	}
	if out, err := f.Run(c.Args("-F", c.Name)...); err != nil {
		return truncated, f.failed("flush chain "+c.Name, out, err)
	}
	if out, err := f.Run(c.Args("-X", c.Name)...); err != nil {
		return truncated, f.failed("delete chain "+c.Name, out, err)
	}
	return truncated, nil
}

// failed wraps a command failure with what was attempted and the command's own
// output, which is where iptables says why (a missing kernel module, a held
// lock, a table that cannot be initialised).
func (f Family) failed(what string, out []byte, err error) error {
	out = bytes.TrimSpace(out)
	if len(out) == 0 {
		return fmt.Errorf("%s %s failed: %w", f.Name, what, err)
	}
	return fmt.Errorf("%s %s failed: %s: %w", f.Name, what, out, err)
}
