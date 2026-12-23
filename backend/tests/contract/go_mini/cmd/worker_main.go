package main

import (
	"os"

	"github.com/klauspost/compress/gzip"
)

func main() {
	w := gzip.NewWriter(os.Stdout)
	defer w.Close()
}
