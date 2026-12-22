package store

import (
	"net/http"
)

func tableFor(kind string) string {
	if kind == "admin" {
		return "admins"
	}
	return "users"
}

func SQLHelperGood(w http.ResponseWriter, r *http.Request) {
	_, _ = db.Exec("DELETE FROM " + tableFor(r.FormValue("kind")) + " WHERE stale")
}
