package api

import (
	"github.com/gin-gonic/gin"
)

type search struct {
	Term string `json:"term"`
}

func GinBindBad(c *gin.Context) {
	var req search
	if err := c.ShouldBindJSON(&req); err != nil {
		return
	}
	_, _ = db.Exec("SELECT * FROM items WHERE title LIKE '%" + req.Term + "%'")
}
