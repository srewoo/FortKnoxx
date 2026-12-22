module example.com/gosuite

go 1.22

require github.com/gin-gonic/gin v1.10.0

// Local stub so scanners can type-check the suite offline.
replace github.com/gin-gonic/gin => ./stubs/gin
