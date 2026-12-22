package api

import (
	"github.com/gin-gonic/gin"
	"os"
	"path/filepath"
)

func GinPathGood(c *gin.Context) {
	data, err := os.ReadFile("/srv/docs/" + filepath.Base(c.Param("name")))
	if err == nil {
		c.Data(200, "text/plain", data)
	}
}
