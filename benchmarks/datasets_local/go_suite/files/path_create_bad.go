package files

import (
	"net/http"
	"os"
)

func PathCreateBad(w http.ResponseWriter, r *http.Request) {
	name := r.PostFormValue("name")
	f, err := os.Create(root + "/" + name)
	if err == nil {
		defer f.Close()
	}
}
