package web

import (
	"fmt"
	"html"
	"net/http"
)

func XSSAttrBad(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "<a href='%s'>next</a>", html.EscapeString(r.FormValue("next")))
}
