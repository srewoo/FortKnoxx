package files

import (
	"os"
	"path/filepath"
)

const banner = "banner.txt"

func PathConstGood() ([]byte, error) {
	return os.ReadFile(filepath.Join(root, banner))
}
