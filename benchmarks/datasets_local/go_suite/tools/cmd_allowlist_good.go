package tools

import (
	"net/http"
	"os/exec"
)

var allowedTools = map[string]string{"disk": "df", "mem": "free"}

func CmdAllowlistGood(w http.ResponseWriter, r *http.Request) {
	program, ok := allowedTools[r.FormValue("tool")]
	if !ok {
		return
	}
	_ = exec.Command(program).Run()
}
