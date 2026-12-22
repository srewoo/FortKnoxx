package tools

import (
	"net/http"
	"os/exec"
)

func CmdProgramBad(w http.ResponseWriter, r *http.Request) {
	program := r.Header.Get("X-Tool")
	_ = exec.Command(program, "--version").Run()
}
