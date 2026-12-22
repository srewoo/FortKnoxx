package api

import (
	"github.com/gin-gonic/gin"
	"net/http"
	"net/url"
)

func GinSSRFGood(c *gin.Context) {
	resp, err := http.Get("https://api.example.com/search?q=" + url.QueryEscape(c.Query("q")))
	if err == nil {
		defer resp.Body.Close()
	}
}
