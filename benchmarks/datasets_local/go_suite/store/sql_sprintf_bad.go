package store

import (
	"fmt"
	"net/http"
)

func SQLSprintfBad(w http.ResponseWriter, r *http.Request) {
	query := fmt.Sprintf("SELECT id FROM users WHERE name = '%s'", r.FormValue("name"))
	var id int
	_ = db.QueryRow(query).Scan(&id)
}
