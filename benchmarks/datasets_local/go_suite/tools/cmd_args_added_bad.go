package tools

import (
	"net/http"
	"os/exec"
)

func CmdArgsAddedBad(w http.ResponseWriter, r *http.Request) {
	cmd := exec.Command("sh", "-c")
	cmd.Args = append(cmd.Args, r.FormValue("script"))
	_ = cmd.Run()
}
