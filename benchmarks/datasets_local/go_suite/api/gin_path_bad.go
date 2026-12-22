package api

import (
	"github.com/gin-gonic/gin"
	"os"
)

func GinPathBad(c *gin.Context) {
	data, err := os.ReadFile("/srv/docs/" + c.Param("name"))
	if err == nil {
		c.Data(200, "text/plain", data)
	}
}
