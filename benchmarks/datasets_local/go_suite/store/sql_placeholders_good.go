package store

import (
	"net/http"
	"strings"
)

func SQLPlaceholdersGood(w http.ResponseWriter, r *http.Request) {
	ids := r.URL.Query()["id"]
	args := make([]any, 0, len(ids))
	marks := make([]string, 0, len(ids))
	for _, id := range ids {
		args = append(args, id)
		marks = append(marks, "?")
	}
	_, _ = db.Exec("DELETE FROM users WHERE id IN ("+strings.Join(marks, ",")+")", args...)
}
