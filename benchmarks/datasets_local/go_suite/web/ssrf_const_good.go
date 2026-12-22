package web

import (
	"net/http"
)

const statusURL = "http://status.internal/health"

func SSRFConstGood(w http.ResponseWriter, r *http.Request) {
	url := statusURL
	resp, err := http.Get(url)
	if err == nil {
		defer resp.Body.Close()
	}
}
