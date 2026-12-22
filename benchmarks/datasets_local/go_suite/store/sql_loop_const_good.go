package store

import (
	"fmt"
)

func SQLLoopConstGood() {
	for _, table := range []string{"audit", "sessions"} {
		_, _ = db.Exec(fmt.Sprintf("DELETE FROM %s WHERE expired", table))
	}
}
