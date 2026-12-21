package checkdeps

import (
	"path/filepath"

	"github.com/sandialabs/abox/internal/mountutil"
)

// platformResolveTool special-cases the one Linux tool that goes by more than
// one name. The unmount helper is fusermount or fusermount3, depending on the
// distribution's fuse packaging; asking mountutil, which runs it, keeps this
// check and the unmount command agreeing on what counts as installed. For
// every other tool it returns not-ok so resolveTool falls back to the generic
// PATH check.
func platformResolveTool(name string) (path string, ok bool, note string) {
	if name != depFusermount {
		return "", false, ""
	}
	path, err := mountutil.FusermountPath()
	if err != nil {
		return "", true, ""
	}
	if base := filepath.Base(path); base != depFusermount {
		note = "found as " + base
	}
	return path, true, note
}
