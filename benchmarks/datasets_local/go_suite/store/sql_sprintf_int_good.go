package store

import (
	"fmt"
	"net/http"
	"strconv"
)

func SQLSprintfIntGood(w http.ResponseWriter, r *http.Request) {
	age, err := strconv.Atoi(r.FormValue("age"))
	if err != nil {
		return
	}
	query := fmt.Sprintf("SELECT id FROM users WHERE age = %d", age)
	var id int
	_ = db.QueryRow(query).Scan(&id)
}
