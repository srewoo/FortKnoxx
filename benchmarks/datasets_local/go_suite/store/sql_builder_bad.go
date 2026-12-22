package store

import (
	"net/http"
	"strings"
)

func SQLBuilderBad(w http.ResponseWriter, r *http.Request) {
	var b strings.Builder
	b.WriteString("SELECT * FROM users WHERE 1=1")
	for _, tag := range r.URL.Query()["tag"] {
		b.WriteString(" AND tag = '" + tag + "'")
	}
	_, _ = db.Exec(b.String())
}
