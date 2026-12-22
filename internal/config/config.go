// Package config provides instance configuration management and path resolution.
package config

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sandialabs/abox/internal/allowlist"
	"github.com/sandialabs/abox/internal/logging"
	"github.com/sandialabs/abox/internal/sysutil"
	"github.com/sandialabs/abox/internal/validation"
)

// LibvirtImagesDir is the shared parent for abox's libvirt disk storage. Each
// user gets a per-uid subtree beneath it (see LibvirtStorageDir); the old
// monolithic root-owned layout directly under this path is treated as legacy
// (see IsLegacyStorage).
const LibvirtImagesDir = "/var/lib/libvirt/images/abox"

// LibvirtStorageDir returns the calling user's per-user disk storage root:
// <LibvirtImagesDir>/<uid>. It lives outside $HOME so the QEMU runtime process
// (libvirt-qemu) can reach the images WITHOUT any ACLs on the user's home
// directory: the privilege helper creates this root owned by the user and setgid
// to the QEMU group, so every image created underneath inherits that group and
// is readable by the VM process via group membership (see the helper's
// EnsureStorageRoot). It is keyed on the NUMERIC uid — not the username — so the
// client and the helper (which derives it from the socket peer uid) compute the
// identical path with no username lookup.
func LibvirtStorageDir() string {
	return filepath.Join(LibvirtImagesDir, strconv.Itoa(os.Getuid()))
}

// UserStorageDir returns the $HOME-based storage root (<base>/disks). It is
// retained for migration/compatibility comparisons and for backends whose VM
// process runs as the calling user (so $HOME is reachable without a separate
// runtime user); the libvirt backend uses LibvirtStorageDir instead.
func UserStorageDir() string {
	base, err := getBaseDir()
	if err != nil {
		// Its callers (vfkit/vmware) run the VM as the calling user, so falling back
		// to the Linux root-owned LibvirtImagesDir would be both wrong-platform and
		// unwritable. Degrade to a per-user temp path (writable by this user) and
		// warn, rather than returning a path the caller cannot use.
		logging.Warn("could not determine home directory for storage root; using a temporary location", "error", err)
		return filepath.Join(os.TempDir(), "abox", "disks")
	}
	return filepath.Join(base, "disks")
}

// Default values for new instances.
const (
	DefaultBase = "ubuntu-24.04"
	DefaultDisk = "20G"
	// DefaultUpstream is empty, meaning "use the host's system resolver" (read
	// from /etc/resolv.conf in dnsfilter.NewServer). A hardcoded public resolver
	// like 8.8.8.8 fails on networks where it is unreachable (air-gapped or
	// egress-filtered environments, and our e2e host). An explicit upstream still
	// overrides.
	DefaultUpstream = ""

	// DefaultHTTPMaxConnections caps concurrent client connections to the HTTP
	// filter proxy, bounding host fd/goroutine use against a hostile VM. A
	// zero/unset value in a saved config resolves to this default at startup.
	DefaultHTTPMaxConnections = 512
)

// SSH usernames for supported distros.
const (
	defaultUser   = "ubuntu" // also used for unknown base images
	userAlmaLinux = "almalinux"
	userRocky     = "cloud-user"
	userCentOS    = "centos"
	userDebian    = "debian"
)

// lockFile holds the file descriptor for the global lock.
// Note: This global is safe because abox is a single-threaded CLI tool.
// Each command runs to completion before the next starts.
var lockFile File

// GenerateBridgeName creates a valid Linux bridge name (max 15 chars, the Linux
// IFNAMSIZ limit) that is unique per (uid, instance name). Bridge devices live in
// the host-wide interface namespace and key the host egress iptables chains
// (which hash the bridge name), so folding the uid into the hash keeps two users'
// same-named instances from colliding on a shared host. The result is always
// "abx-" + 11 base62 chars = 15 chars and passes privilege.ValidateBridgeName.
// Base62 (not hex) packs all 64 bits of the truncated hash into the 11 chars
// IFNAMSIZ leaves, so an offline search for an instance name whose bridge
// collides with another user's costs ~2^64 hashes instead of ~2^44. The
// "abx-" prefix is deliberately disjoint from every legacy derivation ("abox-",
// "ab-"): the privilege helper gives legacy-named bridges a weaker, teardown-only
// authorization, and a shared namespace would let an offline hash search mint a
// legacy name that collides with another user's CURRENT bridge. The helper
// authorizes egress operations by recomputing this derivation from the socket
// peer uid — keep the two in sync (see the sync test in internal/privilege).
func GenerateBridgeName(uid int, instanceName string) string {
	h := sha256.Sum256(fmt.Appendf(nil, "%d/%s", uid, instanceName))
	return "abx-" + base62Hash(h) // 4 + 11 = 15 chars
}

// base62Hash encodes the first 8 bytes of h as exactly 11 base62 chars
// (62^11 > 2^64, so no bits are lost).
func base62Hash(h [sha256.Size]byte) string {
	const alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	v := binary.BigEndian.Uint64(h[:8])
	var out [11]byte
	for i := range out {
		out[i] = alphabet[v%62]
		v /= 62
	}
	return string(out[:])
}

// LegacyBridgeName is the name-only bridge derivation: short names
// "abox-<name>", long names "ab-<hash(name)>". The vfkit and vmware backends use
// it for their own (single-user) networks; for libvirt it is what abox v0.10 and
// earlier recorded, which IsPreV011 recognizes. Do not use for new libvirt
// instances.
func LegacyBridgeName(instanceName string) string {
	if len("abox-"+instanceName) <= 15 {
		return "abox-" + instanceName
	}
	h := sha256.Sum256([]byte(instanceName))
	return fmt.Sprintf("ab-%x", h[:6]) // 3 + 12 = 15 chars
}

// DomainNameFor returns the per-user libvirt domain name for an instance. The
// libvirt domain namespace (qemu:///system) is shared by every user of the host,
// so the owning uid is folded into the name to keep two users' same-named
// instances distinct — and human-readable in `virsh list`.
func DomainNameFor(uid int, instanceName string) string {
	return fmt.Sprintf("abox-%d-%s", uid, instanceName)
}

// FilterNameFor returns the per-user libvirt nwfilter name for an instance
// (shared host-global namespace, like DomainNameFor).
func FilterNameFor(uid int, instanceName string) string {
	return fmt.Sprintf("abox-%d-%s-traffic", uid, instanceName)
}

// LegacyDomainName and LegacyFilterName reproduce the name-only libvirt
// derivations used by abox v0.10 and earlier, for the pre-v0.11 salvage path
// (export's halt check, remove's ownership-checked undefine and cleanup hints).
func LegacyDomainName(instanceName string) string { return "abox-" + instanceName }

// LegacyFilterName returns the pre-multi-user nwfilter name (see LegacyDomainName).
func LegacyFilterName(instanceName string) string { return "abox-" + instanceName + "-traffic" }

// libvirtBackend is the libvirt backend identifier (internal/backend/libvirt.Name).
// Duplicated here because config cannot import the backend packages.
const libvirtBackend = "libvirt"

// usesLibvirt reports whether the instance runs on the libvirt backend, the only
// backend whose host-global object names became per-user in v0.11. v0.10.1 always
// recorded the backend; an empty value is treated as libvirt on Linux (its default).
func (i *Instance) usesLibvirt() bool {
	return i.Backend == libvirtBackend || (i.Backend == "" && runtime.GOOS == "linux")
}

// IsPreV011 reports whether this is a libvirt instance created by abox v0.10.x or
// earlier: its host objects (domain abox-<name>, the name-only bridge, nwfilter
// abox-<name>-traffic) live under the old shared names, which v0.11 no longer
// manages. Such instances are refused by everything except the salvage path
// (export, remove) and read-only commands — see instance.RequireCurrent.
//
// vfkit and vmware keep name-only names on purpose, so this is libvirt-only.
func (i *Instance) IsPreV011() bool {
	return i.usesLibvirt() && i.Bridge == LegacyBridgeName(i.Name)
}

// HasForeignNames reports whether this libvirt instance records a per-user
// bridge that is not the current user's derivation: an instance directory copied
// from another uid, or one created by a pre-release build with a different
// encoding. Its host objects are not ours to manage.
func (i *Instance) HasForeignNames() bool {
	return i.usesLibvirt() && !i.IsPreV011() && i.Bridge != "" &&
		i.Bridge != GenerateBridgeName(os.Getuid(), i.Name)
}

// AcquireLock acquires an exclusive lock on the abox data directory.
// This prevents race conditions during instance creation (port/subnet allocation).
// The lock is held until ReleaseLock is called.
func AcquireLock() error {
	if lockFile != nil {
		return errors.New("lock already held (missing ReleaseLock call)")
	}

	base, err := getBaseDir()
	if err != nil {
		return err
	}

	// Ensure base directory exists
	if err := fsys.MkdirAll(base, 0o700); err != nil {
		return fmt.Errorf("failed to create base directory: %w", err)
	}

	lockPath := filepath.Join(base, ".lock")
	f, err := fsys.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("failed to open lock file: %w", err)
	}

	// Acquire exclusive lock (blocks until available)
	if err := lockFileExclusive(f.Fd()); err != nil {
		f.Close()
		return fmt.Errorf("failed to acquire lock: %w", err)
	}

	lockFile = f
	return nil
}

// ReleaseLock releases the exclusive lock on the abox data directory.
func ReleaseLock() error {
	if lockFile == nil {
		return nil
	}

	// Release the lock
	if err := unlockFile(lockFile.Fd()); err != nil {
		lockFile.Close()
		lockFile = nil
		return fmt.Errorf("failed to release lock: %w", err)
	}

	err := lockFile.Close()
	lockFile = nil
	return err
}

// DNSConfig holds DNS-related configuration for an instance.
type DNSConfig struct {
	Port     int    `yaml:"port"`                // dnsfilter listen port
	Upstream string `yaml:"upstream"`            // upstream DNS server
	LogLevel string `yaml:"log_level,omitempty"` // "debug", "info", "warn", "error" (default: info)
}

// HTTPConfig holds HTTP proxy-related configuration for an instance.
type HTTPConfig struct {
	Port           int    `yaml:"port"`                      // httpfilter proxy port
	LogLevel       string `yaml:"log_level,omitempty"`       // "debug", "info", "warn", "error" (default: info)
	MITM           bool   `yaml:"mitm"`                      // Enable TLS MITM for domain fronting protection
	MaxConnections int    `yaml:"max_connections,omitempty"` // cap on concurrent client connections (0/unset = DefaultHTTPMaxConnections)
	// AllowPrivateTargets is an opt-in list of CIDRs the DNS/HTTP filters may
	// reach despite the default SSRF deny of loopback/private/link-local/metadata
	// ranges. Empty = deny all such targets. Shared by both filters.
	AllowPrivateTargets []string `yaml:"allow_private_targets,omitempty"`
	// AllowedPorts restricts the destination ports the proxy may reach. Empty =
	// built-in defaults (443 for CONNECT/tunnel, 80+443 for absolute-URI forward
	// requests). Widening it lets an allowlisted host be reached on other ports.
	AllowedPorts []int `yaml:"allowed_ports,omitempty"`
	// SecretInjections maps host-side secret values into outbound request headers
	// so the guest never holds the raw credential. Each binding references a key in
	// the per-instance secret store; only the non-sensitive mapping lives here.
	SecretInjections []SecretInjection `yaml:"secret_injections,omitempty"`
	// MITMExceptions lists domains carried as a transparent TLS tunnel (no
	// interception) even when MITM is enabled — for apps that pin certificates and
	// break under interception. An exception only downgrades MITM to a tunnel for an
	// already-allowlisted host; it never grants access. Tunneling forfeits inner-Host
	// inspection and domain-fronting detection for those domains (scoped equivalent
	// of mitm: false). A host matches the domain and all its subdomains.
	MITMExceptions []string `yaml:"mitm_exceptions,omitempty"`
}

// SecretInjection binds a stored secret value to an outbound request header for a
// specific host. The value itself lives in the secret store (keyed by Key), never
// in config. Injection happens only on MITM-intercepted HTTPS requests whose path
// matches PathPrefix (empty = all paths).
type SecretInjection struct {
	Key         string `yaml:"key"`                    // secret store key holding the value
	Host        string `yaml:"host"`                   // exact host to inject into (e.g. api.anthropic.com)
	Header      string `yaml:"header"`                 // header name to set (e.g. x-api-key, Authorization)
	PathPrefix  string `yaml:"path_prefix,omitempty"`  // only inject when the request path matches this prefix
	ValuePrefix string `yaml:"value_prefix,omitempty"` // prepended to the value (e.g. "Bearer ")
}

// ValidateSecretInjections validates a set of secret-injection bindings. Shared by
// Instance.Validate (guards hand-edited config.yaml) and boxfile.Validate.
func ValidateSecretInjections(injections []SecretInjection) error {
	seen := make(map[string]struct{}, len(injections))
	for i, inj := range injections {
		if err := validation.ValidateSecretKey(inj.Key); err != nil {
			return fmt.Errorf("secret_injections[%d]: %w", i, err)
		}
		// Injection matches an exact host; a wildcard entry would pass
		// ValidateDomain but never match at runtime (canonicalization does not
		// expand "*."), silently disabling the binding — reject it explicitly.
		if strings.HasPrefix(inj.Host, "*.") {
			return fmt.Errorf("secret_injections[%d]: host must be an exact host, not a wildcard (%q)", i, inj.Host)
		}
		if err := validation.ValidateDomain(inj.Host); err != nil {
			return fmt.Errorf("secret_injections[%d]: invalid host: %w", i, err)
		}
		if err := validation.ValidateHTTPHeaderName(inj.Header); err != nil {
			return fmt.Errorf("secret_injections[%d]: %w", i, err)
		}
		if err := validation.ValidateHTTPHeaderValue(inj.ValuePrefix); err != nil {
			return fmt.Errorf("secret_injections[%d]: value_prefix: %w", i, err)
		}
		if inj.PathPrefix != "" && !strings.HasPrefix(inj.PathPrefix, "/") {
			return fmt.Errorf("secret_injections[%d]: path_prefix must start with %q", i, "/")
		}
		// Reject duplicate host+header so injection rule ordering is never
		// significant (the proxy would otherwise clobber one with the other).
		// Dedupe on the SAME canonical host form the runtime injection map uses
		// (lowercase + punycode), so IDN-equivalent hosts can't slip past here
		// yet collide at inject time.
		dedupe := allowlist.NormalizeDomain(inj.Host) + "\x00" + strings.ToLower(inj.Header)
		if _, dup := seen[dedupe]; dup {
			return fmt.Errorf("secret_injections[%d]: duplicate host+header (%s, %s)", i, inj.Host, inj.Header)
		}
		seen[dedupe] = struct{}{}
	}
	return nil
}

// ValidateMITMExceptions validates the list of domains that bypass TLS interception
// (carried as a transparent tunnel even when MITM is enabled). Shared by
// Instance.Validate (guards hand-edited config.yaml) and boxfile.Validate.
//
// A leading "*." is accepted and stripped: the runtime matcher (allowlist.Filter)
// already matches a domain and all its subdomains, so "*.example.com" and
// "example.com" are equivalent.
//
// It is a hard error for a secret-injection host to be covered by an exception:
// injection happens only on MITM-intercepted requests, so tunneling such a host
// would silently forward the guest's request without the injected credential (and
// without stripping a guest-supplied one), defeating the credential boundary.
func ValidateMITMExceptions(exceptions []string, injections []SecretInjection) error {
	if len(exceptions) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(exceptions))
	// matcher mirrors the runtime suffix-matching semantics so the conflict check
	// below uses the exact same matching the proxy applies at request time.
	matcher := allowlist.NewFilter()
	for i, host := range exceptions {
		bare := strings.TrimPrefix(strings.TrimSpace(host), "*.")
		// Reject any residual wildcard (e.g. "*.*.example.com" or "a.*.b"): only a
		// single leading "*." is meaningful (the suffix matcher already covers all
		// subdomains). validation.ValidateDomain would accept a leftover "*." label,
		// but the runtime stores it as a literal "*" that matches nothing — a silently
		// inert entry that would still MITM the pinned app with no error.
		if strings.Contains(bare, "*") {
			return fmt.Errorf("mitm_exceptions[%d]: invalid host %q: wildcard only allowed as a single leading %q", i, host, "*.")
		}
		// Normalize to the canonical form the runtime matcher uses (lowercase +
		// punycode) BEFORE validating, so IDN entries like "münchen.de" are checked
		// in their ASCII form — exactly as allowlist.Add does.
		norm := allowlist.NormalizeDomain(bare)
		if err := validation.ValidateDomain(strings.TrimSuffix(norm, ".")); err != nil {
			return fmt.Errorf("mitm_exceptions[%d]: invalid host: %w", i, err)
		}
		// Dedupe on the canonical form so IDN-equivalent or "*."-prefixed duplicates
		// can't slip past.
		if _, dup := seen[norm]; dup {
			return fmt.Errorf("mitm_exceptions[%d]: duplicate host (%q)", i, host)
		}
		seen[norm] = struct{}{}
		matcher.Add(bare)
	}
	// A secret-injection host suffix-covered by an exception can never receive its
	// injected credential (a tunnel has no request to modify) — reject the overlap.
	for j, inj := range injections {
		if matcher.IsAllowed(inj.Host) {
			return fmt.Errorf("mitm_exceptions conflicts with secret_injections[%d] host %q: a tunneled host cannot receive injected credentials", j, inj.Host)
		}
	}
	return nil
}

// MonitorConfig holds monitoring-related configuration for an instance.
type MonitorConfig struct {
	Enabled     bool     `yaml:"enabled"`                // whether Tetragon monitoring is enabled
	Version     string   `yaml:"version,omitempty"`      // Tetragon version to use (empty = latest)
	KprobeMulti bool     `yaml:"kprobe_multi,omitempty"` // enable BPF kprobe_multi attachment
	Kprobes     []string `yaml:"kprobes,omitempty"`      // curated kprobe names (nil = all defaults)
	Policies    []string `yaml:"policies,omitempty"`     // absolute paths to custom TracingPolicy YAML files
}

// Instance represents an abox instance configuration.
type Instance struct {
	Version       int            `yaml:"version"`
	Name          string         `yaml:"name"`
	Backend       string         `yaml:"backend,omitempty"`        // VM backend (libvirt, proxmox, macos); auto-detected if empty
	BackendConfig map[string]any `yaml:"backend_config,omitempty"` // backend-specific overrides (each backend owns its keys)
	StorageDir    string         `yaml:"storage_dir,omitempty"`    // backend storage root for disk images; set at creation time
	CPUs          int            `yaml:"cpus"`
	Memory        int            `yaml:"memory"` // MB
	Base          string         `yaml:"base"`
	Subnet        string         `yaml:"subnet"`                  // e.g., "10.10.10.0/24"
	SubnetPinned  bool           `yaml:"subnet_pinned,omitempty"` // subnet was user-chosen (--subnet / abox.yaml); never auto re-allocated
	Gateway       string         `yaml:"gateway"`                 // e.g., "10.10.10.1"
	Bridge        string         `yaml:"bridge"`                  // libvirt: "abx-<hash>" (see GenerateBridgeName)
	DNS           DNSConfig      `yaml:"dns"`                     // DNS filtering configuration
	HTTP          HTTPConfig     `yaml:"http,omitempty"`          // HTTP proxy filtering configuration
	Monitor       MonitorConfig  `yaml:"monitor,omitempty"`       // Tetragon monitoring configuration
	Provision     []string       `yaml:"provision"`               // provision script paths
	SSHKey        string         `yaml:"ssh_key"`                 // path to SSH private key
	User          string         `yaml:"user"`                    // SSH username (default: ubuntu)
	Disk          string         `yaml:"disk"`                    // e.g., "20G"
	MACAddress    string         `yaml:"mac_address"`             // VM MAC address
	IPAddress     string         `yaml:"ip_address"`              // assigned IP (DHCP or static)
}

// DefaultUserForBase returns the default SSH user for a given base image name.
// Mapping:
//   - almalinux-* -> "almalinux"
//   - rocky-* -> "cloud-user"
//   - centos-* -> "centos"
//   - debian-* -> "debian"
//   - ubuntu-* or unknown -> "ubuntu"
func DefaultUserForBase(base string) string {
	switch {
	case strings.HasPrefix(base, "almalinux-"):
		return userAlmaLinux
	case strings.HasPrefix(base, "rocky-"):
		return userRocky
	case strings.HasPrefix(base, "centos-"):
		return userCentOS
	case strings.HasPrefix(base, "debian-"):
		return userDebian
	default:
		return defaultUser
	}
}

// GetUser returns the SSH user for this instance.
// If User is set, returns that. Otherwise delegates to DefaultUserForBase.
func (i *Instance) GetUser() string {
	if i.User != "" {
		return i.User
	}
	return DefaultUserForBase(i.Base)
}

// GetBackend returns the backend for this instance.
// Returns empty string if the backend should be auto-detected.
func (i *Instance) GetBackend() string {
	return i.Backend
}

// Paths holds all paths for an instance.
type Paths struct {
	Base             string // ~/.local/share/abox
	Instances        string // ~/.local/share/abox/instances
	UserBaseImages   string // ~/.local/share/abox/base (user-writable, for downloads)
	StorageDir       string // <storage_dir>: backend-accessible root for disk images
	BaseImages       string // <storage_dir>/base (backend-accessible)
	TetragonCache    string // ~/.local/share/abox/tetragon (user-writable, for Tetragon downloads)
	Instance         string // ~/.local/share/abox/instances/<name>
	Config           string // ~/.local/share/abox/instances/<name>/config.yaml
	Allowlist        string // ~/.local/share/abox/instances/<name>/allowlist.conf
	Secrets          string // ~/.local/share/abox/instances/<name>/secrets (host-only secret store)
	DiskDir          string // <storage_dir>/instances/<name>
	Disk             string // <storage_dir>/instances/<name>/disk.qcow2
	CloudInitISO     string // <storage_dir>/instances/<name>/cidata.iso
	SSHKey           string // ~/.local/share/abox/instances/<name>/id_ed25519
	KnownHosts       string // ~/.local/share/abox/instances/<name>/known_hosts
	CACert           string // ~/.local/share/abox/instances/<name>/ca-cert.pem (MITM CA)
	CAKey            string // ~/.local/share/abox/instances/<name>/ca-key.pem (MITM CA key)
	DNSSocket        string // DNS filter runtime socket path
	DNSPIDFile       string // dnsfilter PID file
	HTTPSocket       string // HTTP filter runtime socket path
	HTTPPIDFile      string // httpfilter PID file
	MonitorSocket    string // virtio-serial monitor socket path
	MonitorRPCSocket string // monitor daemon RPC socket path
	MonitorPIDFile   string // monitor daemon PID file
	VMNetSocket      string // <Instance>/run/vmnet.sock (macOS vfkit: vmnet-helper's bound datagram socket)

	// RuntimeDirErr records a failure to provision the private runtime directory
	// the six runtime-dir fields above (DNS/HTTP/monitor sockets + PID files)
	// point into — e.g. another user squatted the per-uid temp fallback. The
	// paths are still computed so path-only consumers (list, remove's cleanup,
	// status) keep working; anything that BINDS one of those sockets, spawns a
	// daemon, or READS a PID file to signal it must check this first — files
	// inside an unverified dir are attacker-controllable (see daemon.stopDaemon).
	RuntimeDirErr error

	// Logs directory (new structure)
	LogsDir            string // ~/.local/share/abox/instances/<name>/logs/
	DNSTrafficLog      string // logs/dns.log - DNS allow/block decisions
	HTTPTrafficLog     string // logs/http.log - HTTP allow/block decisions
	MonitorLog         string // logs/monitor.log - Tetragon events
	DNSServiceLog      string // logs/dns-service.log - DNS daemon stderr
	HTTPServiceLog     string // logs/http-service.log - HTTP daemon stderr
	MonitorServiceLog  string // logs/monitor-service.log - Monitor daemon stderr
	ProfileLog         string // logs/profile.log - domain capture (passive mode)
	PrivilegeHelperLog string // logs/privilege-helper.log - privilege helper
	KeyLog             string // logs/keys.log - TLS session keys (for abox tap)
	ProvisionLog       string // logs/provision.log - provision script output
}

// DefaultInstance returns a new instance with default values.
func DefaultInstance(name string) *Instance {
	return &Instance{
		Version: CurrentInstanceVersion,
		Name:    name,
		CPUs:    2,
		Memory:  4096,
		Base:    DefaultBase,
		DNS: DNSConfig{
			Upstream: DefaultUpstream,
		},
		HTTP: HTTPConfig{
			MITM:           true, // Default to enabled for security
			MaxConnections: DefaultHTTPMaxConnections,
		},
		Disk: DefaultDisk,
	}
}

// GetPaths returns all paths for the given instance name.
// Uses the user-owned default storage root (<base>/disks) for disk images.
// Use GetPathsWithStorage to specify a custom storage directory.
func GetPaths(name string) (*Paths, error) {
	return GetPathsWithStorage(name, "")
}

// GetPathsWithStorage returns all paths for the given instance name,
// using storageDir as the root for backend-managed disk images.
// If storageDir is empty, defaults to the user-owned <base>/disks.
func GetPathsWithStorage(name, storageDir string) (*Paths, error) {
	base, err := getBaseDir()
	if err != nil {
		return nil, err
	}

	if storageDir == "" {
		storageDir = filepath.Join(base, "disks")
	} else if err := validateStorageDir(storageDir); err != nil {
		// Defense-in-depth: storageDir flows into disk paths used for os.RemoveAll
		// and qemu-img output. Load validates it, but guard direct callers too.
		return nil, err
	}

	instancesDir := filepath.Join(base, "instances")
	instanceDir := filepath.Join(instancesDir, name)

	// Path traversal protection: ensure the instance directory is still
	// under the instances directory after path cleaning
	cleanInstanceDir := filepath.Clean(instanceDir)
	cleanInstancesDir := filepath.Clean(instancesDir)

	// Check that the cleaned path is still under instances directory
	rel, err := filepath.Rel(cleanInstancesDir, cleanInstanceDir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, errors.New("invalid instance name: path traversal detected")
	}

	// Runtime sockets/PID files live in a per-user private directory
	// (XDG_RUNTIME_DIR, or a verified per-uid 0700 dir under the system temp
	// dir). Never the shared temp dir itself: two users' same-named instances
	// would collide on the socket/PID filenames there, and daemon stale-socket
	// cleanup would remove the other user's live socket. A provisioning failure
	// is NOT fatal here — paths are still computed and the error is recorded in
	// RuntimeDirErr for the socket-binding consumers to enforce, so a squatted
	// fallback dir can't take down every path-only command (list, remove, ...).
	runtimeDir, runtimeDirErr := privateRuntimeDirLenient()
	if runtimeDirErr != nil {
		runtimeDirErr = fmt.Errorf("no private runtime directory for instance sockets: %w", runtimeDirErr)
	}
	socketPath := filepath.Join(runtimeDir, fmt.Sprintf("abox-%s-dns.sock", name))

	// Disk images stored in backend-accessible location
	diskDir := filepath.Join(storageDir, "instances", name)

	// Logs directory under instance
	logsDir := filepath.Join(cleanInstanceDir, "logs")

	return &Paths{
		Base:             base,
		Instances:        instancesDir,
		UserBaseImages:   filepath.Join(base, "base"),
		StorageDir:       storageDir,
		BaseImages:       filepath.Join(storageDir, "base"),
		TetragonCache:    filepath.Join(base, "tetragon"),
		Instance:         cleanInstanceDir,
		Config:           filepath.Join(cleanInstanceDir, "config.yaml"),
		Allowlist:        filepath.Join(cleanInstanceDir, "allowlist.conf"),
		Secrets:          filepath.Join(cleanInstanceDir, "secrets"),
		DiskDir:          diskDir,
		Disk:             filepath.Join(diskDir, "disk.qcow2"),
		CloudInitISO:     filepath.Join(diskDir, "cidata.iso"),
		SSHKey:           filepath.Join(cleanInstanceDir, "id_ed25519"),
		KnownHosts:       filepath.Join(cleanInstanceDir, "known_hosts"),
		CACert:           filepath.Join(cleanInstanceDir, "ca-cert.pem"),
		CAKey:            filepath.Join(cleanInstanceDir, "ca-key.pem"),
		DNSSocket:        socketPath,
		DNSPIDFile:       filepath.Join(runtimeDir, fmt.Sprintf("abox-%s-dns.pid", name)),
		HTTPSocket:       filepath.Join(runtimeDir, fmt.Sprintf("abox-%s-http.sock", name)),
		HTTPPIDFile:      filepath.Join(runtimeDir, fmt.Sprintf("abox-%s-http.pid", name)),
		MonitorSocket:    filepath.Join(cleanInstanceDir, "monitor.sock"),
		MonitorRPCSocket: filepath.Join(runtimeDir, fmt.Sprintf("abox-%s-monitor.sock", name)),
		MonitorPIDFile:   filepath.Join(runtimeDir, fmt.Sprintf("abox-%s-monitor.pid", name)),
		VMNetSocket:      filepath.Join(cleanInstanceDir, "run", "vmnet.sock"),
		RuntimeDirErr:    runtimeDirErr,

		// Logs directory (new structure)
		LogsDir:            logsDir,
		DNSTrafficLog:      filepath.Join(logsDir, "dns.log"),
		HTTPTrafficLog:     filepath.Join(logsDir, "http.log"),
		MonitorLog:         filepath.Join(logsDir, "monitor.log"),
		DNSServiceLog:      filepath.Join(logsDir, "dns-service.log"),
		HTTPServiceLog:     filepath.Join(logsDir, "http-service.log"),
		MonitorServiceLog:  filepath.Join(logsDir, "monitor-service.log"),
		ProfileLog:         filepath.Join(logsDir, "profile.log"),
		PrivilegeHelperLog: filepath.Join(logsDir, "privilege-helper.log"),
		KeyLog:             filepath.Join(logsDir, "keys.log"),
		ProvisionLog:       filepath.Join(logsDir, "provision.log"),
	}, nil
}

// getBaseDir returns the base directory for abox data.
func getBaseDir() (string, error) {
	// Use XDG_DATA_HOME if set, otherwise ~/.local/share
	dataHome := fsys.Getenv("XDG_DATA_HOME")
	if dataHome == "" {
		home, err := fsys.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("failed to get home directory: %w", err)
		}
		dataHome = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(dataHome, "abox"), nil
}

// ValidateSocketPaths checks that every unix-domain socket path abox will bind
// for an instance fits within the platform's sun_path limit. It is enforced only
// on macOS (103-byte cap; see socketpath_darwin.go) — off macOS it is a no-op
// (see socketpath_other.go for the rationale and the known long-XDG_RUNTIME_DIR
// limitation). On macOS a long instance name under the lengthy $TMPDIR runtime
// dir can overflow the cap and make net.Listen("unix", …) fail with an opaque
// "invalid argument"; catching it at create/import time yields an actionable
// "use a shorter name" error instead.
func ValidateSocketPaths(paths *Paths) error {
	if maxUnixSocketPathLen <= 0 || paths == nil {
		return nil
	}
	sockets := map[string]string{
		"DNS filter":  paths.DNSSocket,
		"HTTP filter": paths.HTTPSocket,
		"monitor RPC": paths.MonitorRPCSocket,
		"monitor":     paths.MonitorSocket,
		"vmnet":       paths.VMNetSocket,
	}
	for label, p := range sockets {
		if len(p) > maxUnixSocketPathLen {
			return fmt.Errorf(
				"%s socket path is too long for this platform (%d > %d bytes): %s"+
					" (use a shorter instance name — the name is part of the socket path)",
				label, len(p), maxUnixSocketPathLen, p)
		}
	}
	return nil
}

// Base-image on-disk extensions. The format is fixed per-platform (see
// UserBaseImageExt), so these name the two possibilities rather than a free set.
const (
	extQcow2 = ".qcow2" // Linux (libvirt/KVM)
	extRaw   = ".raw"   // macOS (vfkit)
)

// UserBaseImageExt returns the file extension (including the leading dot) for
// base images on this host. The same extension applies to both the user cache
// (paths.UserBaseImages) and the backend storage dir (paths.BaseImages) because
// the backend disk format is fixed per-platform:
//   - Linux (libvirt/KVM): ".qcow2"
//   - macOS (vfkit):       ".raw" (Apple Virtualization.framework cannot read qcow2)
//
// `abox base pull` produces files with this extension, backends clone/copy using
// the same extension, and callers that look up base images by name (list, remove,
// prune, EnsureBaseImage) should all use this helper.
func UserBaseImageExt() string {
	if runtime.GOOS == "darwin" {
		return extRaw
	}
	return extQcow2
}

// UserBaseImageName returns the canonical base image filename for this host
// (e.g., "ubuntu-24.04.raw" on macOS, "ubuntu-24.04.qcow2" on Linux). Applies to
// both user cache and backend storage — see UserBaseImageExt.
func UserBaseImageName(base string) string {
	return base + UserBaseImageExt()
}

// BaseImageExts returns every on-disk base-image extension to probe when looking
// up a base image by name, with this host's native extension first. Callers that
// only construct a path use UserBaseImageName; callers that must *discover* an
// existing base (and may encounter one written for another backend/platform)
// should probe all of these. Mirrors baseImageExts in e2e/helpers_test.go.
func BaseImageExts() []string {
	if UserBaseImageExt() == extRaw {
		return []string{extRaw, extQcow2}
	}
	return []string{extQcow2, extRaw}
}

// RuntimeDir returns the user's runtime directory for sockets and temp files.
// Uses XDG_RUNTIME_DIR if set, otherwise falls back to /run/user/<uid>.
// Returns an error if the directory doesn't exist.
func RuntimeDir() (string, error) {
	dir := fsys.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir = fmt.Sprintf("/run/user/%d", os.Getuid())
	}
	// Normalize after the empty-string fallback: some environments (e.g. WSL)
	// set XDG_RUNTIME_DIR with a trailing slash, which would otherwise produce
	// unclean paths downstream. Clean must run after the fallback since
	// filepath.Clean("") returns ".".
	dir = filepath.Clean(dir)
	if _, err := fsys.Stat(dir); os.IsNotExist(err) {
		return "", fmt.Errorf("runtime directory %s does not exist; ensure you are logged in or set XDG_RUNTIME_DIR", dir)
	}
	return dir, nil
}

// RuntimeDirOr returns the user's runtime directory, or the fallback if unavailable.
// This is useful when a fallback is acceptable (e.g., for sockets that can go elsewhere).
func RuntimeDirOr(fallback string) string {
	dir, err := RuntimeDir()
	if err != nil {
		return fallback
	}
	return dir
}

// LegacyRuntimePath returns where a runtime file (socket/PID basename) lived
// before sockets moved from the SHARED system temp dir into the per-uid private
// fallback: the per-user runtime dir when present (same as today — no
// difference), else the shared temp dir itself. Read-fallback only, for
// managing daemons started by an older abox (mirrors vfkit's resolvePIDFile
// precedent); writers must always use the Paths fields.
func LegacyRuntimePath(basename string) string {
	return filepath.Join(RuntimeDirOr(os.TempDir()), basename)
}

// PrivateRuntimeDir returns a per-user, owner-only directory for abox's runtime
// sockets and PID files (the dns/http/monitor daemons). It prefers the per-user
// runtime directory (XDG_RUNTIME_DIR, else /run/user/<uid>). Where none exists,
// it uses the verified per-user $TMPDIR (macOS, see SecureRuntimeDir), and
// failing that falls back to privateRuntimeFallback (per-OS, see privateruntime_unix.go /
// privateruntime_other.go): on unix a verified per-uid 0700 subdirectory of the
// system temp directory — NEVER the shared temp directory itself: there, two
// users' same-named instances would collide on the socket/PID filenames, and
// daemon stale-socket cleanup would delete the other user's live socket. A
// fallback that fails verification is a hard error rather than a silent
// downgrade to shared paths.
func PrivateRuntimeDir() (string, error) {
	dir, err := privateRuntimeDirLenient()
	if err != nil {
		return "", err
	}
	return dir, nil
}

// privateRuntimeDirLenient is PrivateRuntimeDir, except that on failure it
// still returns the directory it attempted alongside the error. GetPaths uses
// it to keep computing socket paths (so path-only consumers like `abox list`
// keep working when the fallback dir is squatted) while recording the error
// for the socket-binding consumers to enforce (Paths.RuntimeDirErr).
func privateRuntimeDirLenient() (string, error) {
	// The per-user runtime dir (systemd-provisioned 0700) is trusted as-is,
	// matching the previous behavior of these socket paths; the strict squat
	// verification in the unix fallback is for the shared temp dir only.
	if dir, err := RuntimeDir(); err == nil {
		return dir, nil
	}
	// On macOS there is no XDG_RUNTIME_DIR or /run/user/<uid>, but $TMPDIR is
	// already a per-user 0700 directory. SecureRuntimeDir verifies exactly that
	// (it is what the privilege-helper socket is trusted on), so use it directly:
	// it is where v0.10 put these sockets, and a per-uid subdirectory would only
	// eat into the 104-byte sun_path budget. On Linux it resolves like RuntimeDir
	// (XDG_RUNTIME_DIR, /run/user/<uid>), so it adds nothing once that failed.
	if dir, err := SecureRuntimeDir(); err == nil {
		return dir, nil
	}
	return privateRuntimeFallback()
}

// SecureRuntimeDir returns the platform's per-user secure runtime directory for
// hosting the privilege-helper socket, after asserting it is safe to use.
//
// Resolution is platform-specific via the runtimeDirFallback seam:
//   - linux: XDG_RUNTIME_DIR if set, otherwise /run/user/<uid>.
//   - darwin: $TMPDIR (os.TempDir()); macOS has no XDG_RUNTIME_DIR or
//     /run/user/<uid>, and $TMPDIR is a per-user 0700 directory.
//
// The chosen directory is then validated to be an existing directory that is
// owned by the invoking user and not writable by group or other. This refuses
// world-writable locations such as a shared /tmp, where another user could
// pre-create or hijack the helper socket. The linux resolution order (XDG then
// /run/user then error) is preserved.
//
// The result is always filepath.Clean'd. This matters on macOS, where launchd
// exports TMPDIR with a trailing slash ("/var/folders/.../T/"): callers join a
// filename onto this directory to form the privilege-helper socket path, and the
// helper rejects a non-clean --socket argument (see privilege.ValidateSocketPath),
// so an uncleaned dir makes every helper spawn exit non-zero.
func SecureRuntimeDir() (string, error) {
	dir := fsys.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir = runtimeDirFallback()
	}
	dir = filepath.Clean(dir)
	if err := assertSecureRuntimeDir(dir); err != nil {
		return "", err
	}
	return dir, nil
}

// assertSecureRuntimeDir verifies dir exists, is a directory, is owned by the
// invoking UID, and is not group/other-writable. It is the shared guard used by
// the helper socket spawn and external-socket validation paths so a
// world-writable directory (e.g. /tmp) is refused with a clear error. It stats
// through the fsys test seam (unlike assertPrivateFallbackDir, which must
// Lstat the real filesystem — see privateruntime_unix.go); the shared
// ownership/permission core is assertOwnedPrivateDir.
func assertSecureRuntimeDir(dir string) error {
	info, err := fsys.Stat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("secure runtime directory %s does not exist; ensure you are logged in or set XDG_RUNTIME_DIR", dir)
		}
		return fmt.Errorf("stat secure runtime directory %s: %w", dir, err)
	}
	// 0o022: reject group/other WRITABLE — only the owner may be able to create
	// the helper socket there (read bits are fine for this directory).
	return assertOwnedPrivateDir(info, 0o022,
		"secure runtime directory "+dir,
		"refusing to use it for the privilege helper socket")
}

// assertOwnedPrivateDir is the shared trust core of assertSecureRuntimeDir and
// assertPrivateFallbackDir: the already-stat'ed entry must be a directory, have
// no permission bits from mask, and be owned by the invoking user. Each caller
// keeps its own stat discipline (fsys seam vs real-filesystem Lstat + symlink
// rejection) and passes its own label/remediation; the checks themselves must
// not diverge. FileOwner reports ok=false where ownership cannot be determined;
// that fails closed rather than trusting an unowned directory.
func assertOwnedPrivateDir(info os.FileInfo, mask os.FileMode, label, remediation string) error {
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory; %s", label, remediation)
	}
	if info.Mode().Perm()&mask != 0 {
		return fmt.Errorf("%s is accessible to other users (mode %o); %s", label, info.Mode().Perm(), remediation)
	}
	uidOwner, _, ok := sysutil.FileOwner(info)
	if !ok {
		return fmt.Errorf("cannot determine owner of %s (ownership checks unsupported on this platform)", label)
	}
	if uidOwner != os.Getuid() {
		return fmt.Errorf("%s is owned by uid %d, not the current user (uid %d); %s", label, uidOwner, os.Getuid(), remediation)
	}
	return nil
}

// EnsureDirs creates user-writable directories for an instance.
// Backend-specific storage directories (disk images, base images) are created
// by the backend's DiskManager during Create and EnsureBaseImage operations.
func EnsureDirs(paths *Paths) error {
	// Fail fast if the instance's socket paths would overflow the platform's
	// unix sun_path limit (macOS + long instance name); a no-op elsewhere. This
	// is the shared chokepoint for instance creation (create + import), so a
	// long-named instance can never be provisioned only to fail later at bind
	// time with an opaque "invalid argument".
	if err := ValidateSocketPaths(paths); err != nil {
		return err
	}

	// User directories (0o700) - config, ssh keys, logs
	// These contain sensitive data like SSH keys and configs.
	userDirs := []string{
		paths.Instances,
		paths.Instance,
		paths.LogsDir, // logs subdirectory
	}
	for _, dir := range userDirs {
		if err := fsys.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("failed to create directory %s: %w", dir, err)
		}
	}

	return nil
}

// Load loads an instance configuration from disk.
// It validates security-sensitive fields to prevent injection attacks.
// If the instance has a StorageDir configured, disk paths are computed
// relative to that directory instead of the default LibvirtImagesDir.
func Load(name string) (*Instance, *Paths, error) {
	// First pass: load config to get the storage dir
	initialPaths, err := GetPaths(name)
	if err != nil {
		return nil, nil, err
	}

	logging.Debug("loading instance config", "path", initialPaths.Config)

	data, err := fsys.ReadFile(initialPaths.Config)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read config: %w", err)
	}

	var inst Instance
	if err := yaml.Unmarshal(data, &inst); err != nil {
		return nil, nil, fmt.Errorf("failed to parse config: %w", err)
	}

	// Validate config version
	if err := CheckVersion(inst.Version, CurrentInstanceVersion, "instance config"); err != nil {
		return nil, nil, err
	}

	// Validate security-sensitive fields to prevent injection attacks
	// from manually edited or corrupted config files
	if err := inst.Validate(); err != nil {
		return nil, nil, fmt.Errorf("invalid config: %w", err)
	}

	// Recompute paths with the instance's persisted storage dir. Any non-empty
	// value is honored, including the legacy root-owned LibvirtImagesDir that
	// pre-upgrade instances persisted: their disk still lives there, so resolving
	// to it (rather than silently falling back to the new <base>/disks default,
	// where no disk exists) keeps start/stop/remove/export operating on the real
	// image instead of orphaning it.
	paths := initialPaths
	if inst.StorageDir != "" {
		// Normalize so every consumer (path construction, IsLegacyStorage) sees a
		// canonical value regardless of benign forms (trailing slash) on disk.
		inst.StorageDir = filepath.Clean(inst.StorageDir)
		paths, err = GetPathsWithStorage(name, inst.StorageDir)
		if err != nil {
			return nil, nil, err
		}
	}

	return &inst, paths, nil
}

// Validate checks that the instance configuration is valid.
// This is called automatically by Load() to ensure configs loaded from disk
// are safe to use.
func (i *Instance) Validate() error {
	// Validate instance name
	if err := validation.ValidateInstanceName(i.Name); err != nil {
		return fmt.Errorf("invalid instance name: %w", err)
	}

	// The backend name is intentionally not validated here: it is only ever used
	// as a registry key, and backend.Get (via factory.BackendFor) rejects unknown
	// or unavailable backends at resolution time with a clear error. Validating it
	// here would require config -> backend, which cycles (backend -> config).

	// Validate SSH user (if set, defaults are handled by GetUser)
	if i.User != "" {
		if err := validation.ValidateSSHUser(i.User); err != nil {
			return fmt.Errorf("invalid SSH user: %w", err)
		}
	}

	// Validate MAC address
	if i.MACAddress != "" {
		if err := validation.ValidateMACAddress(i.MACAddress); err != nil {
			return fmt.Errorf("invalid MAC address: %w", err)
		}
	}

	// Validate DNS log level
	if err := validation.ValidateLogLevel(i.DNS.LogLevel); err != nil {
		return fmt.Errorf("dns: %w", err)
	}

	// Validate the HTTP filter settings
	if err := validateHTTPConfig(&i.HTTP); err != nil {
		return err
	}

	// Note: DNS/HTTP filter ports are NOT range-validated here. They are normally
	// auto-allocated (0 in config) and the privileged helper bounds them at Apply
	// time; validating here would make a config with an out-of-range port fail to
	// Load at all, which would also break read-only/teardown commands (stop,
	// remove, status) for that instance.

	// Validate the persisted storage dir (user-editable in config.yaml). It must
	// be an absolute, traversal-free path: it is joined into disk paths that flow
	// to os.RemoveAll (Delete) and qemu-img output.
	if err := validateStorageDir(i.StorageDir); err != nil {
		return err
	}

	// Validate resource limits
	if err := validation.ValidateResourceLimits(i.CPUs, i.Memory); err != nil {
		return err
	}

	// Validate disk size
	return validation.ValidateDiskSize(i.Disk)
}

// validateHTTPConfig checks the HTTP filter settings. Split out of Validate so
// that function stays within its cognitive-complexity budget; each check already
// prefixes its own error with "http: ", so callers must not wrap again.
func validateHTTPConfig(h *HTTPConfig) error {
	// Validate HTTP log level
	if err := validation.ValidateLogLevel(h.LogLevel); err != nil {
		return fmt.Errorf("http: %w", err)
	}

	// Validate HTTP max connections (0 = unset, resolved to the default at startup).
	if h.MaxConnections < 0 {
		return fmt.Errorf("http: max_connections must be >= 0 (got %d)", h.MaxConnections)
	}

	// Validate allow_private_targets CIDR syntax so a hand-edited config.yaml fails
	// at Load rather than only when the daemon starts (mirrors boxfile.Validate,
	// which uses filterbase.NewTargetChecker). We only check syntax here — config
	// cannot import filterbase (filterbase imports config), so the full policy
	// check (e.g. rejecting a default-route CIDR) still happens at daemon start via
	// filterbase.NewTargetChecker.
	for _, cidr := range h.AllowPrivateTargets {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("http: invalid allow_private_targets CIDR %q: %w", cidr, err)
		}
	}

	// Validate allowed_ports range (1-65535); empty = built-in defaults.
	for _, p := range h.AllowedPorts {
		if p < 1 || p > 65535 {
			return fmt.Errorf("http: allowed_ports entries must be 1-65535 (got %d)", p)
		}
	}

	// Validate secret-injection bindings so a hand-edited config.yaml fails at
	// Load rather than only when the daemon starts.
	if err := ValidateSecretInjections(h.SecretInjections); err != nil {
		return fmt.Errorf("http: %w", err)
	}

	// Validate MITM exceptions (and their conflict with secret injections) so a
	// hand-edited config.yaml fails at Load rather than only when the daemon starts.
	if err := ValidateMITMExceptions(h.MITMExceptions, h.SecretInjections); err != nil {
		return fmt.Errorf("http: %w", err)
	}

	return nil
}

// IsLegacyStorage reports whether an instance's disk storage predates the
// group-owned per-user storage model and cannot be managed by it: the old
// monolithic root-owned layout directly under LibvirtImagesDir (shared across
// users, no per-uid subdir). Such instances must be migrated with abox v0.10.x's
// `abox migrate` first. A per-user subdir LibvirtImagesDir/<uid> shares the
// LibvirtImagesDir prefix and is explicitly NOT legacy — the caller's own (the
// current default) or another user's. The latter turns up when an instance
// directory was copied from that user: it is foreign (see HasForeignNames), not
// old, and advice to migrate or delete its disk would point at their files.
func IsLegacyStorage(inst *Instance, paths *Paths) bool {
	perUser := LibvirtStorageDir()
	if inst.StorageDir == perUser || validation.PathWithin(paths.Disk, perUser) {
		return false
	}
	if inPerUserStorage(inst.StorageDir) || inPerUserStorage(paths.Disk) {
		return false
	}
	return inst.StorageDir == LibvirtImagesDir || validation.PathWithin(paths.Disk, LibvirtImagesDir)
}

// DiskInOtherUsersStorage reports whether the instance's disk lies in ANOTHER
// user's per-user storage root. That is what an instance directory copied from
// that user records, whatever its bridge naming (current or pre-v0.11): the
// disk, and any VM using it, are theirs. Salvage commands must not read it,
// delete it, or treat a domain that uses it as this instance's own.
func DiskInOtherUsersStorage(inst *Instance, paths *Paths) bool {
	own := LibvirtStorageDir()
	foreign := func(p string) bool {
		return inPerUserStorage(p) && p != own && !validation.PathWithin(p, own)
	}
	return foreign(filepath.Clean(inst.StorageDir)) || foreign(filepath.Clean(paths.Disk))
}

// inPerUserStorage reports whether path is, or lies inside, some user's
// per-user storage root LibvirtImagesDir/<uid>. The legacy layout's own
// entries directly under LibvirtImagesDir ("instances", "base") are never
// all-digit, so the two cannot be confused.
func inPerUserStorage(path string) bool {
	rel, ok := strings.CutPrefix(filepath.Clean(path), LibvirtImagesDir+string(filepath.Separator))
	if !ok {
		return false
	}
	first, _, _ := strings.Cut(rel, string(filepath.Separator))
	if first == "" {
		return false
	}
	for _, r := range first {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// validateStorageDir rejects a storage dir that is relative or escapes via "..".
// An empty value (the common case) is fine — it resolves to the default later.
//
// Benign non-canonical forms (a trailing slash, "." segments) are tolerated:
// they do not change the target directory and are normalized at load time. We do
// not reject them, because that would make the whole instance fail to Load and
// break read-only/teardown commands (stop, remove, status) for it too.
func validateStorageDir(dir string) error {
	if dir == "" {
		return nil
	}
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("storage_dir must be an absolute path (got %q)", dir)
	}
	if slices.Contains(strings.Split(dir, string(filepath.Separator)), "..") {
		return fmt.Errorf("storage_dir must not contain '..' path traversal (got %q)", dir)
	}
	return nil
}

// Save saves an instance configuration to disk.
func Save(inst *Instance, paths *Paths) error {
	logging.Debug("saving instance config", "path", paths.Config)

	data, err := yaml.Marshal(inst)
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	// Use restrictive permissions (0o600) for config files since they
	// contain sensitive information like IP addresses, ports, and SSH key paths.
	if err := fsys.WriteFile(paths.Config, data, 0o600); err != nil {
		return fmt.Errorf("failed to write config: %w", err)
	}

	return nil
}

// Exists checks if an instance exists.
func Exists(name string) bool {
	paths, err := GetPaths(name)
	if err != nil {
		return false
	}
	_, err = fsys.Stat(paths.Config)
	return err == nil
}

// List returns all instance names.
func List() ([]string, error) {
	paths, err := GetPaths("")
	if err != nil {
		return nil, err
	}

	entries, err := fsys.ReadDir(paths.Instances)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read instances directory: %w", err)
	}

	var names []string
	for _, entry := range entries {
		if entry.IsDir() {
			configPath := filepath.Join(paths.Instances, entry.Name(), "config.yaml")
			if _, err := fsys.Stat(configPath); err == nil {
				names = append(names, entry.Name())
			}
		}
	}
	return names, nil
}

// Delete removes an instance's configuration directory.
func Delete(name string) error {
	paths, err := GetPaths(name)
	if err != nil {
		return err
	}
	return fsys.RemoveAll(paths.Instance)
}

// DeriveHostIP derives the guest's IP address from its gateway by replacing the
// host octet with .10 (gateway "10.10.20.1" -> "10.10.20.10", "192.168.128.1"
// -> "192.168.128.10"). Used to seed Instance.IPAddress, which serves as the
// certificate SAN and the fallback IP when the backend can't report a live one.
//
// A malformed or non-IPv4 gateway returns "" rather than a silently wrong address
// like "0.0.0.10" — the .10 convention is load-bearing (pf subnet-keying, nwfilter
// gateway rules), so a bad derivation must be visible (callers/GenerateNetworkConfig
// reject an empty IP) instead of plausible-but-wrong.
func DeriveHostIP(gateway string) string {
	ip := net.ParseIP(gateway)
	if ip == nil {
		return ""
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.10", ip4[0], ip4[1], ip4[2])
}

// routeProbe reports whether the host already routes the subnet whose gateway is
// gatewayIP. It defaults to a no-op so unit tests never shell out to `ip`/`route`;
// the real binary wires the platform prober via SetRouteProbe in main. See
// RouteConflicts.
var routeProbe = func(gatewayIP string) bool { return false }

// SetRouteProbe installs the host-route prober used by subnet allocation to skip
// /24s the host already routes elsewhere (e.g. a VPN). Called once from the abox
// binary's main; left as a no-op under test.
func SetRouteProbe(f func(gatewayIP string) bool) { routeProbe = f }

// RouteConflicts reports whether the host already has a route covering the /24
// whose gateway is gatewayIP. It is the exported entry point backends use during
// allocation (vfkit) and the create command uses to warn about an explicit
// --subnet that collides with a host route. No-op (false) unless SetRouteProbe
// has installed a real prober.
func RouteConflicts(gatewayIP string) bool { return routeProbe(gatewayIP) }

// parseSubnetPool parses a subnet pool CIDR and returns its IPv4 base address,
// whose first two octets prefix every allocated /24. Shared by AllocateSubnet
// and global config parsing so a bad subnet_pool is rejected when the config is
// loaded, by the same rule the allocator applies.
func parseSubnetPool(pool string) (net.IP, error) {
	_, poolNet, err := net.ParseCIDR(pool)
	if err != nil {
		return nil, fmt.Errorf("invalid subnet pool %q: %w", pool, err)
	}
	poolIP := poolNet.IP.To4()
	if poolIP == nil {
		return nil, fmt.Errorf("invalid subnet pool %q: IPv6 not supported", pool)
	}
	return poolIP, nil
}

// definedSubnetsProbe returns the IPv4 CIDRs already claimed by networks DEFINED
// on the shared host backend (e.g. all libvirt networks, across every user).
// Unlike UsedInstanceSubnets (which sees only the calling user's own instance
// configs) and the route probe (which sees only active networks), this covers
// another user's defined-but-stopped network — the remaining cross-user
// double-book window. CIDRs come back at their real prefix length so a candidate
// inside a WIDER network is caught too. Defaults to a no-op so unit tests never
// shell out; the real binary wires a virsh-backed prober via
// SetDefinedSubnetsProbe in main. Must fail-open (nil on error) so a flaky probe
// never blocks allocation.
var definedSubnetsProbe = func() []*net.IPNet { return nil }

// SetDefinedSubnetsProbe installs the host-defined-network subnet prober used by
// subnet allocation to skip ranges already claimed by any user's defined network
// on the shared backend. Called once from the abox binary's main; no-op under test.
func SetDefinedSubnetsProbe(f func() []*net.IPNet) { definedSubnetsProbe = f }

// DefinedSubnets returns the subnets claimed by networks defined on the shared
// host backend (fail-open: nil when no prober is wired or probing fails). Exposed
// so network create can re-check for a cross-user double-book after defining.
func DefinedSubnets() []*net.IPNet { return definedSubnetsProbe() }

// SubnetOverlapsDefined reports whether the candidate CIDR overlaps any of the
// given networks. Containment in BOTH directions (rather than an equality test
// on the CIDR string) is what catches a candidate nested in a WIDER network —
// e.g. a host network on 10.10.0.0/16 covers every /24 in the default pool — and
// a NARROWER network nested in the candidate — e.g. a host 10.10.10.128/25
// inside a /24 candidate. (For CIDRs, any overlap means one contains the
// other's base address, so the two containment tests are exhaustive.)
func SubnetOverlapsDefined(subnet string, nets []*net.IPNet) bool {
	_, candidate, err := net.ParseCIDR(subnet)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(nets, func(n *net.IPNet) bool {
		return n != nil && (n.Contains(candidate.IP) || candidate.Contains(n.IP))
	})
}

// AllocateSubnet finds the next available subnet for a new instance.
// If pool is empty, it uses the global config pool (default "10.10.0.0/16"). A
// global config that fails to parse is an error, not a silent fallback.
func AllocateSubnet(pool string) (subnet, gateway string, thirdOctet int, err error) {
	if pool == "" {
		globalCfg, err := LoadGlobalConfig()
		if err != nil {
			return "", "", 0, err
		}
		pool = globalCfg.SubnetPool
	}

	poolIP, err := parseSubnetPool(pool)
	if err != nil {
		return "", "", 0, err
	}

	usedSubnets, err := UsedInstanceSubnets()
	if err != nil {
		return "", "", 0, err
	}

	// Ranges claimed by networks DEFINED on the shared host (all users' networks,
	// including stopped ones) so two users can't double-book a /24 that the route
	// probe would miss while the other's network is down. Fail-open (nil).
	definedNets := definedSubnetsProbe()

	// Try third octets starting from 10. Skip subnets already claimed by another
	// instance (checked first, so claimed subnets cost zero probes), any /24 that
	// overlaps a network already defined on the host, and, via the fail-open
	// host-route probe, any /24 the host already routes elsewhere (e.g. a VPN
	// split-include) so the guest stays reachable from the host.
	for i := 10; i < 255; i++ {
		candidateSubnet := fmt.Sprintf("%d.%d.%d.0/24", poolIP[0], poolIP[1], i)
		candidateGateway := fmt.Sprintf("%d.%d.%d.1", poolIP[0], poolIP[1], i)

		if usedSubnets[candidateSubnet] || SubnetOverlapsDefined(candidateSubnet, definedNets) {
			continue
		}
		if !routeProbe(candidateGateway) {
			return candidateSubnet, candidateGateway, i, nil
		}
	}

	return "", "", 0, fmt.Errorf("no available subnets in pool %s", pool)
}

// UsedInstanceSubnets returns the set of /24 CIDRs already claimed by existing
// instances, so subnet allocators can skip them. Instance configs that cannot be
// loaded are logged and skipped (allocation continues around them); instances
// with no recorded subnet are omitted. A failure to enumerate instances is
// returned so callers can decide whether to fail or fall back.
//
// It is shared by every subnet allocator (the default 10.10/16 pool here and the
// vfkit host-mode 192.168.128/24 pool) so the "scan existing instances" logic is
// written once; each allocator keeps its own octet range and exhaustion policy.
func UsedInstanceSubnets() (map[string]bool, error) {
	names, err := List()
	if err != nil {
		return nil, err
	}
	used := make(map[string]bool)
	for _, name := range names {
		inst, _, err := Load(name)
		if err != nil {
			logging.Warn("skipping unreadable instance config during subnet allocation", "instance", name, "error", err)
			continue
		}
		if inst.Subnet != "" {
			used[inst.Subnet] = true
		}
	}
	return used, nil
}

// cgnatNet is the RFC 6598 shared address space (100.64.0.0/10). Like RFC
// 1918 space it is never globally routed, so it is a valid instance subnet.
var cgnatNet = &net.IPNet{IP: net.IPv4(100, 64, 0, 0).To4(), Mask: net.CIDRMask(10, 32)}

// allowedInstanceSubnet reports whether an IPv4 network address lies in space
// abox accepts for an instance network: RFC 1918 private ranges or RFC 6598
// shared address space.
func allowedInstanceSubnet(ipv4 net.IP) bool {
	return ipv4.IsPrivate() || cgnatNet.Contains(ipv4)
}

// ValidateSubnet validates a user-provided subnet and checks for conflicts.
// Returns the gateway IP and third octet if valid.
func ValidateSubnet(subnet string) (gateway string, thirdOctet int, err error) {
	// Parse the subnet
	ip, ipNet, err := net.ParseCIDR(subnet)
	if err != nil {
		return "", 0, fmt.Errorf("invalid subnet %q: %w", subnet, err)
	}

	// Must be a /24
	ones, _ := ipNet.Mask.Size()
	if ones != 24 {
		return "", 0, fmt.Errorf("subnet must be /24 (got /%d)", ones)
	}

	ipv4 := ip.To4()
	if ipv4 == nil {
		return "", 0, errors.New("IPv6 not supported")
	}

	// Check the fourth octet is 0 (network address)
	if ipv4[3] != 0 {
		return "", 0, fmt.Errorf("subnet must end with .0 (got .%d)", ipv4[3])
	}

	// The instance network becomes a connected route on the host, so every
	// host packet to this /24 goes to the guest bridge. A subnet can come from
	// an untrusted repo's abox.yaml, so restrict it to address space that is
	// never globally routed: a public, loopback, link-local, multicast, or
	// reserved /24 would hijack or blackhole host traffic to that range (e.g.
	// the host's DNS server).
	if !allowedInstanceSubnet(ipv4) {
		return "", 0, fmt.Errorf("subnet %s is not in a private range; use a /24 inside 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, or 100.64.0.0/10", subnet)
	}

	// Check for conflicts with existing instances. Compare by overlap rather
	// than by string so non-canonical spellings of an in-use subnet are caught.
	instances, err := List()
	if err != nil {
		return "", 0, err
	}

	for _, name := range instances {
		inst, _, err := Load(name)
		if err != nil {
			logging.Warn("skipping corrupted instance config during subnet validation", "instance", name, "error", err)
			continue
		}
		if inst.Subnet == "" {
			continue
		}
		if _, used, err := net.ParseCIDR(inst.Subnet); err == nil && SubnetOverlapsDefined(ipNet.String(), []*net.IPNet{used}) {
			return "", 0, fmt.Errorf("subnet %s is already used by instance %q", subnet, name)
		}
	}

	gateway = fmt.Sprintf("%d.%d.%d.1", ipv4[0], ipv4[1], ipv4[2])
	thirdOctet = int(ipv4[2])

	return gateway, thirdOctet, nil
}
