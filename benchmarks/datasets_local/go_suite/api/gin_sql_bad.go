package api

import (
	"github.com/gin-gonic/gin"
)

func GinSQLBad(c *gin.Context) {
	name := c.Query("name")
	_, _ = db.Exec("UPDATE users SET seen = 1 WHERE name = '" + name + "'")
}
