package cloudinit

// Contribution holds cloud-init content from a single feature.
type Contribution struct {
	WriteFiles []string // YAML blocks starting with "  - path: ..."
	// Individual bootcmd items starting with "  - ...". cloud-init joins all
	// items into ONE /bin/sh script, so items share shell variables: keep
	// variable names unique across contributors.
	Bootcmd  []string
	Runcmd   []string          // Individual runcmd items starting with "  - ..."
	ISOFiles map[string]string // dstFilename -> srcPath for ISO piggyback
}

// Contributor produces cloud-init content for a specific feature.
type Contributor interface {
	Contribute() (*Contribution, error)
}
