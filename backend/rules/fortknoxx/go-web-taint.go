package fixtures

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
)

func commands(w http.ResponseWriter, r *http.Request) {
	// ruleid: fortknoxx-go-command-injection
	exec.Command("sh", "-c", "ping "+r.FormValue("host")).Run()
	cmd := exec.Command("sh", "-c")
	// ruleid: fortknoxx-go-command-injection
	cmd.Args = append(cmd.Args, r.FormValue("script"))
	n, _ := strconv.Atoi(r.FormValue("n"))
	// ok: fortknoxx-go-command-injection
	exec.Command("sleep", strconv.Itoa(n)).Run()
	// ok: fortknoxx-go-command-injection
	exec.Command("git", "log", "--", r.FormValue("file")).Run()
	// ruleid: fortknoxx-go-command-injection
	exec.Command("kubectl", "exec", "pod", "--", "sh", "-c", r.FormValue("script")).Run()
}

func anonymousHandler() {
	http.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		// ruleid: fortknoxx-go-command-injection
		exec.Command("sh", "-c", "ping "+r.FormValue("host")).Run()
	})
}

type input struct{ Path string }

func body(w http.ResponseWriter, r *http.Request) {
	var in input
	json.NewDecoder(r.Body).Decode(&in)
	// ruleid: fortknoxx-go-path-traversal
	os.ReadFile("/srv/" + in.Path)
}

func bound(c *gin.Context) {
	var in input
	c.ShouldBindJSON(&in)
	// ruleid: fortknoxx-go-path-traversal
	os.Stat("/srv/" + in.Path)
	// ruleid: fortknoxx-go-path-traversal
	os.Open(c.Request.Header.Get("X-File"))
}

func paths(c *gin.Context) {
	// ruleid: fortknoxx-go-path-traversal
	os.ReadFile("/srv/" + c.Param("name"))
	// ok: fortknoxx-go-path-traversal
	os.ReadFile(filepath.Join("/srv", filepath.Base(c.Param("name"))))
	// ruleid: fortknoxx-go-directory-traversal
	os.RemoveAll(filepath.Join("/srv", filepath.Base(c.Param("name"))))
	user, _ := c.Get("user")
	// ok: fortknoxx-go-path-traversal
	os.ReadFile(user.(string))
	user, _ = c.Get("other")
	// ok: fortknoxx-go-path-traversal
	os.ReadFile(user.(string))
}

func fiberHeader(c *fiber.Ctx) error {
	// ruleid: fortknoxx-go-path-traversal
	os.ReadFile("/srv/" + c.Get("X-File"))
	return nil
}

func calls(c *gin.Context) {
	// ruleid: fortknoxx-go-ssrf
	http.Get(c.Query("url"))
	// ok: fortknoxx-go-ssrf
	http.Get("https://api.example.com/status")
	// ok: fortknoxx-go-ssrf
	http.Get("https://api.example.com/items/" + url.PathEscape(c.Query("id")))
	// ruleid: fortknoxx-go-ssrf
	http.Get("https://" + url.PathEscape(c.Query("host")))
	// ruleid: fortknoxx-go-ssrf
	http.DefaultClient.Get(c.Query("url"))
	// ruleid: fortknoxx-go-open-redirect
	c.Redirect(302, c.Query("next"))
	// ok: fortknoxx-go-open-redirect
	c.Redirect(302, "/home")
	// ok: fortknoxx-go-open-redirect
	c.Redirect(302, "/items/"+c.Param("id"))
	// ruleid: fortknoxx-go-open-redirect
	c.Redirect(302, "/"+c.Param("id"))
}

func toHTTPS(w http.ResponseWriter, r *http.Request) {
	// ok: fortknoxx-go-open-redirect
	http.Redirect(w, r, "https://"+r.Host+r.URL.Path, 301)
}

func queries(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	// ruleid: fortknoxx-go-sql-injection
	db.Exec("DELETE FROM t WHERE id = " + id)
	// ok: fortknoxx-go-sql-injection
	db.Exec("DELETE FROM t WHERE id = ?", id)
	// ruleid: fortknoxx-go-sql-injection
	db.Query("SELECT * FROM t WHERE id = " + id)
	// ruleid: fortknoxx-go-sql-injection
	pool.Query(r.Context(), "SELECT * FROM t WHERE id = "+id)
	// ok: fortknoxx-go-sql-injection
	pool.Query(r.Context(), "SELECT * FROM t WHERE id = $1", id)
	// ok: fortknoxx-go-sql-injection
	db.Query("SELECT context FROM t WHERE id = ?", id)
	// ruleid: fortknoxx-go-sql-injection
	db.Prepare("SELECT * FROM t WHERE id = " + id)
}

func links(w http.ResponseWriter, r *http.Request) {
	// ruleid: fortknoxx-go-xss-link
	fmt.Fprintf(w, "<a href='%s'>next</a>", html.EscapeString(r.FormValue("next")))
	// ruleid: fortknoxx-go-xss-link
	fmt.Fprintf(w, "<a href='%s'>next</a>", url.PathEscape(r.FormValue("next")))
	// ok: fortknoxx-go-xss-link
	fmt.Fprintf(w, "<p>%s</p>", html.EscapeString(r.FormValue("name")))
}
