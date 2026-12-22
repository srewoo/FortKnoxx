package files

import (
	"net/http"
	"os"
	"path/filepath"
)

func PathBaseGood(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.URL.Query().Get("file"))
	data, err := os.ReadFile(filepath.Join(root, name))
	if err == nil {
		_, _ = w.Write(data)
	}
}
