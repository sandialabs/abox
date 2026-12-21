//go:build e2e

package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/sandialabs/abox/internal/config"
)

// virshOut runs virsh against the system libvirtd and fails the test on error.
func virshOut(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("virsh", append([]string{"-c", "qemu:///system"}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("virsh %s: %v %s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// virshTry runs virsh and ignores the outcome (cleanup of things that may not
// exist).
func virshTry(args ...string) {
	_ = exec.Command("virsh", append([]string{"-c", "qemu:///system"}, args...)...).Run()
}

var uuidLine = regexp.MustCompile(`(?m)^\s*<uuid>.*</uuid>\n`)

// defineXML defines a libvirt object from XML with the given virsh verb.
func defineXML(t *testing.T, verb, xml string) {
	t.Helper()
	f := filepath.Join(t.TempDir(), verb+".xml")
	if err := os.WriteFile(f, []byte(xml), 0o644); err != nil {
		t.Fatal(err)
	}
	virshOut(t, verb, f)
}

// mustReplace replaces every occurrence of old, failing if there is none: the
// conversion below must not silently stop matching abox's output.
func mustReplace(t *testing.T, what, s, old, repl string) string {
	t.Helper()
	if !strings.Contains(s, old) {
		t.Fatalf("%s does not mention %q, so it cannot be rewritten to its pre-v0.11 form:\n%s", what, old, s)
	}
	return strings.ReplaceAll(s, old, repl)
}

// legacyNames are the name-only host object names abox v0.10 used.
type legacyNames struct{ domain, bridge, filter string }

func legacyNamesFor(name string) legacyNames {
	return legacyNames{config.LegacyDomainName(name), config.LegacyBridgeName(name), config.LegacyFilterName(name)}
}

// makeLegacy rewrites the runner's freshly created (never started) instance
// into the shape abox v0.10 left behind: the same disk and instance data, but
// domain, network and nwfilter under names derived from the instance name
// alone, and a config recording the name-only bridge. Using this version's own
// objects as the starting point keeps everything else about them real.
func makeLegacy(t *testing.T, name string) legacyNames {
	t.Helper()
	uid := os.Getuid()
	dom, bridge := config.DomainNameFor(uid, name), config.GenerateBridgeName(uid, name)
	l := legacyNamesFor(name)
	t.Cleanup(func() {
		virshTry("destroy", l.domain)
		virshTry("undefine", l.domain)
		virshTry("net-destroy", l.bridge)
		virshTry("net-undefine", l.bridge)
		virshTry("nwfilter-undefine", l.filter)
	})

	x := uuidLine.ReplaceAllString(virshOut(t, "dumpxml", "--inactive", dom), "")
	x = mustReplace(t, "domain XML", x, "<name>"+dom+"</name>", "<name>"+l.domain+"</name>")
	x = mustReplace(t, "domain XML", x, bridge, l.bridge)
	x = strings.ReplaceAll(x, config.FilterNameFor(uid, name), l.filter)
	n := uuidLine.ReplaceAllString(virshOut(t, "net-dumpxml", "--inactive", bridge), "")
	n = mustReplace(t, "network XML", n, bridge, l.bridge)

	virshOut(t, "undefine", dom)
	virshTry("net-destroy", bridge)
	virshOut(t, "net-undefine", bridge)
	defineXML(t, "net-define", n)
	defineXML(t, "nwfilter-define", "<filter name='"+l.filter+"' chain='root'/>\n")
	defineXML(t, "define", x)

	_, paths, err := config.Load(name)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg, err := os.ReadFile(paths.Config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Config, []byte(mustReplace(t, "config.yaml", string(cfg), bridge, l.bridge)), 0o600); err != nil {
		t.Fatal(err)
	}
	inst, _, err := config.Load(name)
	if err != nil || !inst.IsPreV011() {
		t.Fatalf("the rewritten instance is not recognised as pre-v0.11 (err %v)", err)
	}
	return l
}

// legacyChains returns the firewall chain names the privilege helper derived
// for a bridge (prefix + first 8 bytes of sha256(bridge), hex).
func legacyChains(bridge string) (input, forward string) {
	sum := sha256.Sum256([]byte(bridge))
	h := hex.EncodeToString(sum[:8])
	return "ABOX-" + h, "ABOXF-" + h
}

// TestInGuestLegacySalvage covers the pre-v0.11 path on real libvirt objects,
// which the release notes list as unit-tested only. An instance left by abox
// v0.10 has its domain, network and nwfilter under names derived from the
// instance name alone, so any user can compute them. This version must:
//
//   - show it as legacy, refuse to operate it, and say how to salvage it;
//   - refuse to export or remove it while its old-named VM runs;
//   - not let another user, holding a config for the same name, remove the
//     VM: only the disk proves whose it is;
//   - export, remove and re-import it under per-user names, and print cleanup
//     commands for the shared-name leftovers that really remove them all.
//
//nolint:gocyclo // one sequential scenario; its steps depend on each other
func TestInGuestLegacySalvage(t *testing.T) {
	requireGuest(t)
	leakCheck(t)
	env := newTestEnv(t)
	other := newGuestUser(t, env, secondUser)
	installRunnerBlankBase(t)
	other.installBlankBase(t)
	tmpl := emulationTemplate(t, env)

	name := nestedName("leg")
	diagnoseOnFailure(t, env, name)
	mustOK(t, "create", createEmulated(t, env, name, tmpl, ""))
	_, paths, err := config.Load(name)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	l := makeLegacy(t, name)
	const refusal = "was created by abox v0.10 or earlier"

	t.Run("shown-and-refused", func(t *testing.T) {
		env := env.sub(t)
		found := false
		for line := range strings.SplitSeq(env.mustRun("list").Stdout, "\n") {
			if strings.Contains(line, name) {
				found = true
				if !strings.Contains(line, "legacy") {
					t.Errorf("list does not mark the instance as legacy: %q", line)
				}
			}
		}
		if !found {
			t.Errorf("list does not show the instance")
		}
		if out := env.mustRun("status", name).Stdout; !strings.Contains(out, "legacy") {
			t.Errorf("status does not report legacy:\n%s", out)
		}
		for _, args := range [][]string{{"start", "--no-wait", name}, {"stop", "--force", name}, {"ssh", name, "--", "true"}} {
			r := env.run(args...)
			if r.Success() {
				t.Errorf("`abox %s` succeeded on a pre-v0.11 instance", strings.Join(args, " "))
			} else if !strings.Contains(r.Stderr, refusal) || !strings.Contains(r.Stderr, "abox export "+name) {
				t.Errorf("`abox %s` failed without the salvage guidance:\n%s", strings.Join(args, " "), r.Stderr)
			}
		}
	})

	t.Run("running-vm-blocks-salvage", func(t *testing.T) {
		env := env.sub(t)
		virshOut(t, "net-start", l.bridge)
		virshOut(t, "start", l.domain)
		for _, args := range [][]string{
			{"export", name, filepath.Join(t.TempDir(), "running.abox.tar.gz")},
			{"remove", "--force", name},
		} {
			r := env.runWithTimeout(longTimeout, args...)
			if r.Success() {
				t.Errorf("`abox %s` succeeded while the old-named VM was running", args[0])
			} else if !strings.Contains(r.Stderr, "is not stopped") {
				t.Errorf("`abox %s` failed for another reason:\n%s", args[0], r.Stderr)
			}
		}
		if s := virshState(l.domain); s != "running" {
			t.Errorf("old-named domain is %q after the refused commands, want running", s)
		}
		if _, err := os.Stat(paths.Disk); err != nil {
			t.Errorf("the instance's disk is gone after a refused remove: %v", err)
		}
		virshOut(t, "destroy", l.domain)
	})

	t.Run("other-users-same-name", func(t *testing.T) {
		// The other user has its own instance of this name, whose config we
		// rewrite to the name-only bridge: from its side this looks exactly
		// like its own v0.10 instance, and the old names point at the
		// runner's objects.
		mustOK(t, "other user's create", other.createEmulated(t, name, tmpl, ""))
		otherDom, otherBridge := config.DomainNameFor(other.uid, name), config.GenerateBridgeName(other.uid, name)
		t.Cleanup(func() {
			// Its remove takes the legacy path, which leaves per-user
			// objects alone.
			virshTry("undefine", otherDom)
			virshTry("net-destroy", otherBridge)
			virshTry("net-undefine", otherBridge)
		})
		otherConfig := filepath.Join(other.home, ".local/share/abox/instances", name, "config.yaml")
		other.sudo(t, "sed", "-i", "s/"+otherBridge+"/"+l.bridge+"/", otherConfig)

		if r := other.run(defaultTimeout, "start", "--no-wait", name); r.Success() || !strings.Contains(r.Stderr, refusal) {
			t.Fatalf("the other user's instance is not treated as pre-v0.11, so this proves nothing:\n%s", r.Stderr)
		}
		before := virshOut(t, "dumpxml", "--inactive", l.domain)
		r := mustOK(t, "other user's remove", other.run(defaultTimeout, "remove", "--force", name))
		if strings.Contains(r.Stdout, "Deleted VM") {
			t.Errorf("the other user's remove reports deleting the old-named VM:\n%s", r.Stdout)
		}
		if after := virshOut(t, "dumpxml", "--inactive", l.domain); after != before {
			t.Errorf("the runner's old-named domain changed across the other user's remove")
		}
		if _, err := os.Stat(paths.Disk); err != nil {
			t.Errorf("the runner's disk is gone after the other user's remove: %v", err)
		}
		if x := networkXML(l.bridge); x == "" {
			t.Errorf("the old-named network is gone after the other user's remove")
		}
	})

	t.Run("copied-directory", func(t *testing.T) {
		// A copy of the runner's pre-v0.11 instance directory in the other
		// user's data home. It records the runner's disk, which is exactly
		// what proves ownership of the old-named domain, so the proof must
		// not be taken from a disk in someone else's storage.
		otherInstances := filepath.Join(other.home, ".local/share/abox/instances")
		otherDir := filepath.Join(otherInstances, name)
		asRoot(t, "mkdir", "-p", otherInstances)
		asRoot(t, "cp", "-r", paths.Instance, otherDir)
		asRoot(t, "chown", "-R", other.name+":", filepath.Join(other.home, ".local"))
		t.Cleanup(func() { _ = exec.Command("sudo", "-n", "rm", "-rf", otherDir).Run() })

		if r := other.run(defaultTimeout, "export", name, "/tmp/abox-e2e-never.tar.gz"); r.Success() || !strings.Contains(r.Stderr, "another user's storage") {
			t.Errorf("export from the copy was not refused as another user's disk:\n%s", r.Stderr)
		}
		before := virshOut(t, "dumpxml", "--inactive", l.domain)
		r := mustOK(t, "other user's remove of the copy", other.run(defaultTimeout, "remove", "--force", name))
		if !strings.Contains(r.Stdout, "Skipping host resources") || strings.Contains(r.Stdout, "Deleted VM") {
			t.Errorf("remove of the copy did not skip the owner's host resources:\n%s", r.Stdout)
		}
		if strings.Contains(r.Stdout, "net-undefine") {
			t.Errorf("remove of the copy printed cleanup commands for the owner's shared-name objects:\n%s", r.Stdout)
		}
		if after := virshOut(t, "dumpxml", "--inactive", l.domain); after != before {
			t.Errorf("the runner's old-named domain changed across the removal of a copy")
		}
		if _, err := os.Stat(paths.Disk); err != nil {
			t.Errorf("the runner's disk is gone after the removal of a copy: %v", err)
		}
		if other.can("-e", otherDir) {
			t.Errorf("the copy %s survived remove", otherDir)
		}
	})

	t.Run("export-remove-import", func(t *testing.T) {
		env := env.sub(t)
		// A second pre-v0.11 instance that has never run. The one above has,
		// and exporting an instance that has run is a separate question
		// (TestInGuestExportAfterRun) that must not mask this one.
		name := nestedName("lgx")
		diagnoseOnFailure(t, env, name)
		mustOK(t, "create", createEmulated(t, env, name, tmpl, ""))
		l := makeLegacy(t, name)
		virshOut(t, "net-start", l.bridge)
		// What v0.10's helper left on the host for this bridge.
		in, fwd := legacyChains(l.bridge)
		for _, ipt := range []string{"iptables", "ip6tables"} {
			asRoot(t, ipt, "-w", "-N", in)
			asRoot(t, ipt, "-w", "-I", "INPUT", "1", "-i", l.bridge, "-j", in)
			asRoot(t, ipt, "-w", "-N", fwd)
			asRoot(t, ipt, "-w", "-I", "FORWARD", "1", "-i", l.bridge, "-j", fwd)
		}
		asRoot(t, "iptables", "-w", "-t", "nat", "-A", "PREROUTING", "-i", l.bridge, "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", "45053")
		t.Cleanup(func() { // in case the printed commands below never run
			sh := func(c string) { _ = exec.Command("sudo", "-n", "sh", "-c", c).Run() }
			for _, ipt := range []string{"iptables", "ip6tables"} {
				sh(ipt + " -w -D INPUT -i " + l.bridge + " -j " + in + "; " + ipt + " -w -F " + in + "; " + ipt + " -w -X " + in)
				sh(ipt + " -w -D FORWARD -i " + l.bridge + " -j " + fwd + "; " + ipt + " -w -F " + fwd + "; " + ipt + " -w -X " + fwd)
			}
			sh("iptables -w -t nat -D PREROUTING -i " + l.bridge + " -p udp --dport 53 -j REDIRECT --to-ports 45053")
		})

		archive := filepath.Join(t.TempDir(), name+".abox.tar.gz")
		mustOK(t, "export", env.runWithTimeout(longTimeout, "export", name, archive))
		r := mustOK(t, "remove", env.runWithTimeout(longTimeout, "remove", "--force", name))
		if !strings.Contains(r.Stdout, "Deleted VM "+l.domain) {
			t.Errorf("remove did not report deleting the old-named VM:\n%s", r.Stdout)
		}
		if s := virshState(l.domain); !strings.Contains(s, "failed to get domain") && !strings.Contains(s, "Domain not found") {
			t.Errorf("old-named domain still exists after remove: %q", s)
		}

		// Run the cleanup commands exactly as printed. The NAT line is a
		// listing for the user to act on; do what it says.
		ran := 0
		for line := range strings.SplitSeq(r.Stdout, "\n") {
			cmd := strings.TrimSpace(line)
			if !strings.HasPrefix(line, "  ") || (!strings.HasPrefix(cmd, "virsh ") && !strings.HasPrefix(cmd, "sudo ")) {
				continue
			}
			ran++
			if strings.Contains(cmd, "| grep") {
				cmd = strings.SplitN(cmd, "#", 2)[0]
				rules, err := exec.Command("sh", "-c", strings.ReplaceAll(cmd, "sudo ", "sudo -n ")).Output()
				if err != nil || len(strings.TrimSpace(string(rules))) == 0 {
					t.Errorf("printed NAT listing found nothing (%v): %s", err, cmd)
				}
				for rule := range strings.SplitSeq(strings.TrimSpace(string(rules)), "\n") {
					del := strings.Fields(strings.Replace(rule, "-A ", "-D ", 1))
					asRoot(t, append([]string{"iptables", "-w", "-t", "nat"}, del...)...)
				}
				continue
			}
			if out, err := exec.Command("sh", "-c", strings.ReplaceAll(cmd, "sudo ", "sudo -n ")).CombinedOutput(); err != nil {
				t.Errorf("printed cleanup command failed: %s\n%v %s", cmd, err, out)
			}
		}
		if ran == 0 {
			t.Fatalf("remove printed no cleanup commands:\n%s", r.Stdout)
		}
		for _, s := range hostState(t) {
			for _, leftover := range []string{l.bridge, l.filter, in, fwd} {
				if strings.Contains(s, leftover) || strings.HasSuffix(s, ": "+l.domain) {
					t.Errorf("left on the host after the printed cleanup: %s", s)
				}
			}
		}

		if !importEmulated(t, env, archive) {
			return
		}
		inst, _, err := config.Load(name)
		if err != nil {
			t.Fatalf("config.Load after import: %v", err)
		}
		if want := config.GenerateBridgeName(os.Getuid(), name); inst.Bridge != want {
			t.Errorf("imported instance records bridge %s, want per-user %s", inst.Bridge, want)
		}
		if networkXML(inst.Bridge) == "" {
			t.Errorf("imported instance's network %s is not defined", inst.Bridge)
		}
		if out := env.mustRun("status", name).Stdout; strings.Contains(out, "legacy") {
			t.Errorf("imported instance is still reported as legacy:\n%s", out)
		}
	})
}

// importEmulated imports an archive and reports whether the instance now
// exists. Import does not carry over the domain template override these tests
// use to run without KVM, so on a host without KVM it gets as far as defining
// the domain and is refused by libvirt. That is the test machine's limit, not
// abox's: it is logged, import must then have cleaned up after itself (the
// caller's leakCheck), and the caller skips its post-import checks.
func importEmulated(t *testing.T, env *testEnv, archive string) bool {
	t.Helper()
	r := env.runWithTimeout(longTimeout, "import", archive)
	if r.Success() {
		return true
	}
	if strings.Contains(r.Stdout, "Creating VM...") && strings.Contains(r.Stderr, "does not support virt type 'kvm'") {
		t.Logf("import got as far as defining the domain; this host has no KVM, so the imported instance is not checked further")
		return false
	}
	t.Fatalf("import failed: %v\nstdout: %s\nstderr: %s", r.Err, r.Stdout, r.Stderr)
	return false
}

// TestInGuestForeignInstanceDir covers an instance directory that records
// another user's per-user names: one copied from that user's data home. Its
// host objects are the other user's, and the copy's holder must not be able
// to operate or tear them down through abox. It also checks that list and
// prune stay within the caller's own instances.
func TestInGuestForeignInstanceDir(t *testing.T) {
	requireGuest(t)
	leakCheck(t)
	env := newTestEnv(t)
	other := newGuestUser(t, env, secondUser)
	installRunnerBlankBase(t)
	other.installBlankBase(t)
	tmpl := emulationTemplate(t, env)

	name := nestedName("fid")
	diagnoseOnFailure(t, env, name)
	mustOK(t, "runner's create", createEmulated(t, env, name, tmpl, ""))
	mustOK(t, "runner's start", env.runWithTimeout(longTimeout, "start", "--no-wait", name))
	dom, filter := domainAndFilter(name)
	_, paths, err := config.Load(name)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}

	// Copy the runner's instance directory into the other user's data home.
	otherInstances := filepath.Join(other.home, ".local/share/abox/instances")
	otherDir := filepath.Join(otherInstances, name)
	asRoot(t, "mkdir", "-p", otherInstances)
	asRoot(t, "cp", "-r", paths.Instance, otherDir)
	asRoot(t, "chown", "-R", other.name+":", filepath.Join(other.home, ".local"))
	t.Cleanup(func() { _ = exec.Command("sudo", "-n", "rm", "-rf", otherDir).Run() })

	t.Run("copy-cannot-operate", func(t *testing.T) {
		for _, args := range [][]string{{"start", "--no-wait", name}, {"stop", "--force", name}, {"ssh", name, "--", "true"}} {
			r := other.run(defaultTimeout, args...)
			if r.Success() {
				t.Errorf("`abox %s` succeeded from a copied instance directory", strings.Join(args, " "))
			} else if !strings.Contains(r.Stderr, "do not belong to the current user") {
				t.Errorf("`abox %s` failed for another reason:\n%s", strings.Join(args, " "), r.Stderr)
			}
		}
		assertHostSideHealthy(t, env, name, dom, filter)
	})

	t.Run("copy-remove-spares-owner", func(t *testing.T) {
		filterBefore, err := nwfilterXML(filter)
		if err != nil {
			t.Fatalf("runner's nwfilter: %v", err)
		}
		// Remove discards the copy and nothing else: not the owner's host
		// objects, not the owner's disk, and no advice pointing at them.
		r := mustOK(t, "other user's remove", other.run(defaultTimeout, "remove", "--force", name))
		for _, want := range []string{"Skipping host resources", "Skipping disk"} {
			if !strings.Contains(r.Stdout, want) {
				t.Errorf("remove did not report %q:\n%s", want, r.Stdout)
			}
		}
		if other.can("-e", otherDir) {
			t.Errorf("the copied instance directory %s survived remove", otherDir)
		}
		if advice := r.Stdout + r.Stderr; strings.Contains(advice, "rm -rf "+paths.DiskDir) {
			t.Errorf("remove tells the holder of the copy to delete the owner's disk directory %s:\n%s", paths.DiskDir, advice)
		}
		assertHostSideHealthy(t, env, name, dom, filter)
		if after, err := nwfilterXML(filter); err != nil || after != filterBefore {
			t.Errorf("runner's nwfilter changed or vanished (err %v)", err)
		}
		if _, err := os.Stat(paths.Disk); err != nil {
			t.Errorf("runner's disk is gone: %v", err)
		}
		if _, err := os.Stat(paths.Config); err != nil {
			t.Errorf("runner's instance data is gone: %v", err)
		}
	})

	t.Run("list-and-prune-stay-per-user", func(t *testing.T) {
		env := env.sub(t)
		// A stopped instance each: exactly what prune removes.
		mine, theirs := nestedName("fpm"), nestedName("fpt")
		mustOK(t, "runner's stopped instance", createEmulated(t, env, mine, tmpl, ""))
		mustOK(t, "other user's stopped instance", other.createEmulated(t, theirs, tmpl, ""))
		theirBridge := config.GenerateBridgeName(other.uid, theirs)

		if out := env.mustRun("list").Stdout; !strings.Contains(out, mine) || strings.Contains(out, theirs) {
			t.Errorf("runner's list should show %s and not %s:\n%s", mine, theirs, out)
		}
		if out := mustOK(t, "other user's list", other.run(defaultTimeout, "list")).Stdout; !strings.Contains(out, theirs) || strings.Contains(out, mine) {
			t.Errorf("other user's list should show %s and not %s:\n%s", theirs, mine, out)
		}
		if out := env.mustRun("prune", "--dry-run").Stdout; !strings.Contains(out, mine) || strings.Contains(out, theirs) {
			t.Errorf("runner's prune preview should name %s and not %s:\n%s", mine, theirs, out)
		}
		env.mustRunWithTimeout(longTimeout, "prune", "--force")
		if _, _, err := config.Load(mine); err == nil {
			t.Errorf("prune left the runner's stopped instance %s", mine)
		}
		if out := mustOK(t, "other user's status", other.run(defaultTimeout, "status", theirs)).Stdout; !strings.Contains(out, theirs) {
			t.Errorf("other user's instance is gone after the runner's prune:\n%s", out)
		}
		if networkXML(theirBridge) == "" {
			t.Errorf("other user's network %s is gone after the runner's prune", theirBridge)
		}
		// The running instance is not stale.
		assertHostSideHealthy(t, env, name, dom, filter)
	})
}
