package store

import (
	"net/http"
)

func SQLOrderSwitchGood(w http.ResponseWriter, r *http.Request) {
	column := "created_at"
	switch r.URL.Query().Get("sort") {
	case "name":
		column = "name"
	case "age":
		column = "age"
	}
	rows, err := db.Query("SELECT name FROM users ORDER BY " + column)
	if err == nil {
		defer rows.Close()
	}
}
