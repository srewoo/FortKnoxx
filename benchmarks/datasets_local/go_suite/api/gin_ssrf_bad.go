package api

import (
	"github.com/gin-gonic/gin"
	"net/http"
)

func GinSSRFBad(c *gin.Context) {
	resp, err := http.Get(c.Query("url"))
	if err == nil {
		defer resp.Body.Close()
	}
}
