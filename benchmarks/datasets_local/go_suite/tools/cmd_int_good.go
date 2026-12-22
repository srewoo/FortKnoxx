package tools

import (
	"net/http"
	"os/exec"
	"strconv"
)

func CmdIntGood(w http.ResponseWriter, r *http.Request) {
	count, err := strconv.Atoi(r.FormValue("count"))
	if err != nil {
		return
	}
	_ = exec.Command("sh", "-c", "ping -c "+strconv.Itoa(count)+" localhost").Run()
}
