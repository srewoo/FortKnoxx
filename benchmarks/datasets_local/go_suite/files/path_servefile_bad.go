package files

import (
	"net/http"
)

func PathServeBad(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, root+r.URL.Path)
}
