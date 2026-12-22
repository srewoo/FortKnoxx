package web

import (
	"html/template"
	"net/http"
)

func XSSTemplateGood(w http.ResponseWriter, r *http.Request) {
	body := template.HTML("<h1>" + template.HTMLEscapeString(r.FormValue("title")) + "</h1>")
	_ = page.Execute(w, body)
}
