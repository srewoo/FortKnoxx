package api

import (
	"github.com/gin-gonic/gin"
)

func GinRedirectBad(c *gin.Context) {
	c.Redirect(302, c.Query("next"))
}
