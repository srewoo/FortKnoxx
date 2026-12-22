package store

import (
	"net/http"
)

func byName(name string) string {
	return "SELECT * FROM users WHERE name = '" + name + "'"
}

func SQLHelperBad(w http.ResponseWriter, r *http.Request) {
	_, _ = db.Exec(byName(r.FormValue("name")))
}
