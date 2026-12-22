package tools

import (
	"net/http"
	"os/exec"
)

func CmdConstGood(w http.ResponseWriter, r *http.Request) {
	_ = exec.Command("sh", "-c", "uptime").Run()
}
