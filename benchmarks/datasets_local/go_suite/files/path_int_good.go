package files

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
)

func PathIntGood(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.FormValue("id"), 10, 64)
	if err != nil {
		return
	}
	f, err := os.Open(filepath.Join(root, fmt.Sprintf("report-%d.txt", id)))
	if err == nil {
		defer f.Close()
	}
}
