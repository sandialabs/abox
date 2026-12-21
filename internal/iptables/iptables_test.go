package iptables

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// fake models just enough of iptables: which chains exist, which -C probes
// succeed, and which commands fail (by substring of the joined arguments).
type fake struct {
	ran     []string
	chains  map[string]bool
	present map[string]bool
	fail    map[string]string // substring -> output of the failing command
}

func newFake() *fake {
	return &fake{chains: map[string]bool{}, present: map[string]bool{}, fail: map[string]string{}}
}

func (k *fake) family() Family {
	return Family{
		Name: "iptables",
		Run: func(args ...string) ([]byte, error) {
			line := strings.Join(args, " ")
			k.ran = append(k.ran, line)
			for sub, out := range k.fail {
				if strings.Contains(line, sub) {
					return []byte(out), errors.New("exit status 1")
				}
			}
			switch verb, rest := split(args); verb {
			case "-N":
				if k.chains[rest] {
					return []byte("Chain already exists."), errors.New("exit status 1")
				}
				k.chains[rest] = true
			case "-X":
				delete(k.chains, rest)
			case "-I":
				k.present[strings.Replace(strings.Replace(line, "-I", "-C", 1), " 1 ", " ", 1)] = true
			case "-D":
				delete(k.present, strings.Replace(line, "-D", "-C", 1))
			}
			return nil, nil
		},
		Check: func(args ...string) bool { return k.present[strings.Join(args, " ")] },
		List: func(args ...string) ([]byte, error) {
			if !k.chains[args[len(args)-1]] {
				return nil, errors.New("no such chain")
			}
			return nil, nil
		},
	}
}

// split returns the first verb among the arguments and the argument after it.
func split(args []string) (verb, next string) {
	for i, a := range args {
		if len(a) == 2 && a[0] == '-' && strings.ContainsRune("NXFAID", rune(a[1])) && i+1 < len(args) {
			return a, args[i+1]
		}
	}
	return "", ""
}

var (
	filterChain = Chain{Name: "ABOX-x", Parent: "INPUT", Iface: "br0"}
	mangleChain = Chain{Table: "mangle", Name: "ABOXM-x", Parent: "FORWARD", Iface: "br0"}
	twoRules    = [][]string{{"-p", "tcp", "-j", "ACCEPT"}, {"-j", "DROP"}}
)

func TestBuildCommands(t *testing.T) {
	for _, tc := range []struct {
		chain Chain
		want  []string
	}{
		{filterChain, []string{
			"-w -N ABOX-x", "-w -F ABOX-x",
			"-w -A ABOX-x -p tcp -j ACCEPT", "-w -A ABOX-x -j DROP",
			"-w -I INPUT 1 -i br0 -j ABOX-x",
		}},
		{mangleChain, []string{
			"-w -t mangle -N ABOXM-x", "-w -t mangle -F ABOXM-x",
			"-w -t mangle -A ABOXM-x -p tcp -j ACCEPT", "-w -t mangle -A ABOXM-x -j DROP",
			"-w -t mangle -I FORWARD 1 -i br0 -j ABOXM-x",
		}},
	} {
		k := newFake()
		if err := k.family().Build(tc.chain, twoRules); err != nil {
			t.Fatalf("Build(%s): %v", tc.chain.Name, err)
		}
		if !slices.Equal(k.ran, tc.want) {
			t.Errorf("Build(%s) ran\n %q\nwant\n %q", tc.chain.Name, k.ran, tc.want)
		}
	}
}

// A second Build refills the existing chain and leaves its jump alone.
func TestBuildExistingChainKeepsOneJump(t *testing.T) {
	k := newFake()
	f := k.family()
	for range 2 {
		if err := f.Build(filterChain, twoRules); err != nil {
			t.Fatalf("Build: %v", err)
		}
	}
	jumps := 0
	for _, line := range k.ran {
		if strings.Contains(line, "-I INPUT") {
			jumps++
		}
	}
	if jumps != 1 {
		t.Errorf("inserted %d jumps over two builds, want 1: %q", jumps, k.ran)
	}
}

// Every failing step reports what iptables printed: that is where it names a
// missing kernel module or table.
func TestBuildErrorsCarryCommandOutput(t *testing.T) {
	const said = "can't initialize iptables table `mangle': Table does not exist (do you need to insmod?)"
	for _, step := range []string{"-N ", "-F ", "-A ", "-I "} {
		k := newFake()
		k.fail[step] = said + "\n"
		err := k.family().Build(mangleChain, twoRules)
		if err == nil {
			t.Errorf("Build with failing %q succeeded", step)
			continue
		}
		if !strings.Contains(err.Error(), said) || strings.HasSuffix(err.Error(), "\n") {
			t.Errorf("Build with failing %q: error %q does not carry the trimmed output", step, err)
		}
		if step != "-I " && k.present[strings.Join(mangleChain.JumpArgs("-C"), " ")] {
			t.Errorf("Build with failing %q left a jump to an incomplete chain", step)
		}
	}
}

func TestApplied(t *testing.T) {
	k := newFake()
	f := k.family()
	if f.Applied(filterChain, twoRules) {
		t.Fatal("Applied on an empty table")
	}
	k.present[strings.Join(filterChain.JumpArgs("-C"), " ")] = true
	for _, r := range twoRules {
		k.present[strings.Join(filterChain.RuleArgs("-C", r), " ")] = true
	}
	if !f.Applied(filterChain, twoRules) {
		t.Fatal("Applied with jump and every rule present = false")
	}
	for key := range k.present {
		delete(k.present, key)
		if f.Applied(filterChain, twoRules) {
			t.Errorf("Applied without %q", key)
		}
		k.present[key] = true
	}
}

func TestRemove(t *testing.T) {
	k := newFake()
	f := k.family()
	if err := f.Build(mangleChain, twoRules); err != nil {
		t.Fatal(err)
	}
	k.ran = nil
	truncated, err := f.Remove(mangleChain, 10)
	if err != nil || truncated {
		t.Fatalf("Remove = %v, %v", truncated, err)
	}
	want := []string{
		"-w -t mangle -D FORWARD -i br0 -j ABOXM-x",
		"-w -t mangle -F ABOXM-x", "-w -t mangle -X ABOXM-x",
	}
	if !slices.Equal(k.ran, want) {
		t.Errorf("Remove ran %q, want %q", k.ran, want)
	}

	// Nothing left: a second Remove runs nothing and succeeds.
	k.ran = nil
	if truncated, err := f.Remove(mangleChain, 10); err != nil || truncated || len(k.ran) != 0 {
		t.Errorf("Remove of an absent chain = %v, %v, ran %q", truncated, err, k.ran)
	}
}

// A jump that will not go away stops the loop at the bound and is reported.
func TestRemoveBoundsJumpDeletion(t *testing.T) {
	k := newFake()
	f := k.family()
	f.Check = func(...string) bool { return true }
	truncated, err := f.Remove(filterChain, 3)
	if err != nil || !truncated {
		t.Fatalf("Remove = %v, %v; want truncated", truncated, err)
	}
	if len(k.ran) != 3 {
		t.Errorf("ran %d deletes, want 3: %q", len(k.ran), k.ran)
	}
}
