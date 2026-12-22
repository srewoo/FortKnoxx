package api

import (
	"github.com/gin-gonic/gin"
	"net/url"
)

func GinRedirectGood(c *gin.Context) {
	c.Redirect(302, "/login?next="+url.QueryEscape(c.Query("next")))
}
