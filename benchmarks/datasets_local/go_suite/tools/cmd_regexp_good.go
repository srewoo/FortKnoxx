package tools

import (
	"net/http"
	"os/exec"
	"regexp"
)

var hostPattern = regexp.MustCompile(`^[a-z0-9.]+$`)

func CmdRegexpGood(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	if !hostPattern.MatchString(host) {
		return
	}
	_ = exec.Command("sh", "-c", "ping -c 1 "+host).Run()
}
