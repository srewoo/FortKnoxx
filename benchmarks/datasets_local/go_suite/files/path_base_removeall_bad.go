package files

import (
	"net/http"
	"os"
	"path/filepath"
)

func PathRemoveAllBad(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.FormValue("dir"))
	_ = os.RemoveAll(filepath.Join(root, "uploads", name))
}
