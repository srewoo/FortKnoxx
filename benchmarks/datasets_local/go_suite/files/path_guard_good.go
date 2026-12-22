package files

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

func PathGuardGood(w http.ResponseWriter, r *http.Request) {
	full := filepath.Join(root, r.FormValue("file"))
	if !strings.HasPrefix(full, root+string(os.PathSeparator)) {
		return
	}
	f, err := os.Open(full)
	if err == nil {
		defer f.Close()
	}
}
