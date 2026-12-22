package files

import (
	"net/http"
	"os"
	"path/filepath"
)

func PathJoinBad(w http.ResponseWriter, r *http.Request) {
	data, err := os.ReadFile(filepath.Join(root, r.URL.Query().Get("file")))
	if err == nil {
		_, _ = w.Write(data)
	}
}
