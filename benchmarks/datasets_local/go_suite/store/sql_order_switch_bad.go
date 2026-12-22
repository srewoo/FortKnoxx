package store

import (
	"net/http"
)

func SQLOrderSwitchBad(w http.ResponseWriter, r *http.Request) {
	column := r.URL.Query().Get("sort")
	switch column {
	case "":
		column = "created_at"
	}
	rows, err := db.Query("SELECT name FROM users ORDER BY " + column)
	if err == nil {
		defer rows.Close()
	}
}
