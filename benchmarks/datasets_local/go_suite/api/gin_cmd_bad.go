package api

import (
	"github.com/gin-gonic/gin"
	"os/exec"
)

func GinCmdBad(c *gin.Context) {
	_ = exec.Command("bash", "-c", "convert "+c.PostForm("file")+" out.png").Run()
}
