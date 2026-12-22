package tools

import (
	"net/http"
	"os/exec"
)

func CmdShellBad(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).CombinedOutput()
	_, _ = w.Write(out)
}
