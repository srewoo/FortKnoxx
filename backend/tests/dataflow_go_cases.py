"""Paired vulnerable/safe Go handlers for the dataflow verifier tests."""

from __future__ import annotations

PRELUDE = """package web

import (
    "database/sql"
    "fmt"
    "html"
    "html/template"
    "io"
    "io/ioutil"
    "net/http"
    "net/url"
    "os"
    "os/exec"
    "path/filepath"
    "strconv"
    "strings"

    "github.com/gin-gonic/gin"
    "github.com/google/uuid"
    "github.com/labstack/echo/v4"
)

const base = "/srv/data"

var db *sql.DB
"""

HTTP_HEAD = "func h(w http.ResponseWriter, r *http.Request) {"
HEADS = {"http": HTTP_HEAD, "gin": "func h(c *gin.Context) {", "echo": "func h(c echo.Context) error {"}

SQL, CMD, PATH = "injection.sql", "injection.command", "path_traversal"
SSRF, XSS, REDIRECT, TEMPLATE = "ssrf", "xss", "open_redirect", "injection.template"

# (name, family, framework, vulnerable body, safe body)
CASES: list[tuple[str, str, str, str, str]] = [
    (
        "sql_concat",
        SQL,
        "http",
        'id := r.URL.Query().Get("id")\ndb.Query("SELECT * FROM u WHERE id=" + id) // SINK',
        'id := r.URL.Query().Get("id")\ndb.Query("SELECT * FROM u WHERE id=$1", id) // SINK',
    ),
    (
        "sql_sprintf",
        SQL,
        "http",
        'n := r.FormValue("n")\nq := fmt.Sprintf("SELECT * FROM u WHERE n=\'%s\'", n)\ndb.QueryRow(q) // SINK',
        'n, _ := strconv.Atoi(r.FormValue("n"))\nq := fmt.Sprintf("SELECT * FROM u WHERE n=%d", n)\ndb.QueryRow(q) // SINK',
    ),
    (
        "sql_context",
        SQL,
        "http",
        'db.ExecContext(r.Context(), "DELETE FROM u WHERE id="+r.PostFormValue("id")) // SINK',
        'db.ExecContext(r.Context(), "DELETE FROM u WHERE id=?", r.PostFormValue("id")) // SINK',
    ),
    (
        "sql_builder",
        SQL,
        "http",
        'var sb strings.Builder\nsb.WriteString("SELECT * FROM ")\nsb.WriteString(r.Header.Get("t"))\ndb.Query(sb.String()) // SINK',
        'var sb strings.Builder\nsb.WriteString("SELECT * FROM ")\nsb.WriteString("users")\ndb.Query(sb.String()) // SINK',
    ),
    (
        "sql_allowlist",
        SQL,
        "gin",
        'col := c.Query("col")\nswitch col {\ncase "a":\n    col = "name"\n}\ndb.Query("SELECT * FROM u ORDER BY " + col) // SINK',
        'col := "name"\nswitch c.Query("col") {\ncase "a":\n    col = "age"\ncase "b":\n    col = "id"\n}\ndb.Query("SELECT * FROM u ORDER BY " + col) // SINK',
    ),
    (
        "sql_map_lookup",
        SQL,
        "gin",
        'key := c.Query("k")\ncols := map[string]string{"n": "name"}\ncols[key] = key\ndb.Query("SELECT " + cols["n"] + " FROM u") // SINK',
        'cols := map[string]string{"n": "name", "a": "age"}\ncol := cols[c.Query("k")]\ndb.Query("SELECT " + col + " FROM u") // SINK',
    ),
    (
        "sql_uuid",
        SQL,
        "gin",
        'id := c.Param("id")\ndb.Query("SELECT * FROM u WHERE id=\'" + id + "\'") // SINK',
        'id, err := uuid.Parse(c.Param("id"))\nif err != nil {\n    return\n}\ndb.Query("SELECT * FROM u WHERE id=\'" + id.String() + "\'") // SINK',
    ),
    (
        "sql_gorm_where",
        SQL,
        "gin",
        'g.Where("name = \'" + c.PostForm("n") + "\'") // SINK',
        'g.Where("name = ?", c.PostForm("n")) // SINK',
    ),
    (
        "sql_gorm_raw",
        SQL,
        "echo",
        'g.Raw("SELECT " + c.QueryParam("f")).Scan(&out) // SINK\nreturn nil',
        'g.Raw("SELECT ?", c.QueryParam("f")).Scan(&out) // SINK\nreturn nil',
    ),
    (
        "sql_bind",
        SQL,
        "gin",
        'var req struct{ N string }\nif err := c.ShouldBindJSON(&req); err != nil {\n    return\n}\ndb.Query("SELECT " + req.N) // SINK',
        'var req struct{ N string }\nif err := c.ShouldBindJSON(&req); err != nil {\n    return\n}\ndb.Query("SELECT $1", req.N) // SINK',
    ),
    (
        "sql_prepared",
        SQL,
        "http",
        'stmt, _ := db.Prepare("SELECT * FROM u WHERE id=" + r.FormValue("id")) // SINK\nstmt.Query()',
        'stmt, _ := db.Prepare("SELECT * FROM u WHERE id=?")\nstmt.Query(r.FormValue("id")) // SINK',
    ),
    (
        "sql_int_range",
        SQL,
        "echo",
        'for _, v := range c.QueryParams()["id"] {\n    db.Exec("DELETE FROM u WHERE id=" + v) // SINK\n}\nreturn nil',
        'for _, v := range []string{"1", "2"} {\n    db.Exec("DELETE FROM u WHERE id=?", v) // SINK\n}\nreturn nil',
    ),
    (
        "cmd_shell",
        CMD,
        "http",
        'host := r.FormValue("host")\nexec.Command("sh", "-c", "ping "+host).Run() // SINK',
        'exec.Command("sh", "-c", "uptime").Run() // SINK',
    ),
    (
        "cmd_program",
        CMD,
        "gin",
        'exec.Command(c.Query("bin"), "-v").Run() // SINK',
        'exec.Command("ls", "-l", "/tmp").Run() // SINK',
    ),
    (
        "cmd_context",
        CMD,
        "gin",
        'exec.CommandContext(c, "bash", "-c", c.PostForm("s")).Output() // SINK',
        'n, _ := strconv.Atoi(c.PostForm("n"))\nexec.CommandContext(c, "bash", "-c", "head -n "+strconv.Itoa(n)).Output() // SINK',
    ),
    (
        "cmd_dead_branch",
        CMD,
        "echo",
        'debug := true\nif debug {\n    exec.Command("sh", "-c", c.FormValue("x")).Run() // SINK\n}\nreturn nil',
        'const debug = false\nif debug {\n    exec.Command("sh", "-c", c.FormValue("x")).Run() // SINK\n}\nreturn nil',
    ),
    (
        "cmd_slice",
        CMD,
        "http",
        'args := []string{"-c", r.FormValue("c")}\nexec.Command("sh", args...).Run() // SINK',
        'args := []string{"-c", "date"}\nexec.Command("sh", args...).Run() // SINK',
    ),
    (
        "path_open",
        PATH,
        "http",
        'name := r.URL.Query().Get("f")\nos.Open(filepath.Join(base, name)) // SINK',
        'name := filepath.Base(r.URL.Query().Get("f"))\nos.Open(filepath.Join(base, name)) // SINK',
    ),
    (
        "path_readfile",
        PATH,
        "gin",
        'data, _ := os.ReadFile(base + "/" + c.Param("f")) // SINK\n_ = data',
        'data, _ := os.ReadFile(base + "/" + filepath.Base(c.Param("f"))) // SINK\n_ = data',
    ),
    (
        "path_ioutil",
        PATH,
        "gin",
        'ioutil.WriteFile(c.Query("p"), []byte("x"), 0600) // SINK',
        'ioutil.WriteFile(filepath.Join(base, "log.txt"), []byte(c.Query("p")), 0600) // SINK',
    ),
    (
        "path_servefile",
        PATH,
        "http",
        "http.ServeFile(w, r, r.URL.Path) // SINK",
        'http.ServeFile(w, r, "static/index.html") // SINK',
    ),
    (
        "path_gin_file",
        PATH,
        "gin",
        'c.File(c.Query("f")) // SINK',
        'c.File(filepath.Join(base, filepath.Base(c.Query("f")))) // SINK',
    ),
    (
        "path_int",
        PATH,
        "echo",
        'os.Create("/tmp/" + c.Param("id")) // SINK\nreturn nil',
        'id, _ := strconv.ParseInt(c.Param("id"), 10, 64)\nos.Create(fmt.Sprintf("/tmp/%d", id)) // SINK\nreturn nil',
    ),
    (
        "ssrf_get",
        SSRF,
        "http",
        'http.Get(r.URL.Query().Get("u")) // SINK',
        'http.Get("https://api.example.com/health") // SINK',
    ),
    (
        "ssrf_escaped_query",
        SSRF,
        "gin",
        'http.Get("http://" + url.QueryEscape(c.Query("h"))) // SINK',
        'http.Get("https://api.example.com/s?q=" + url.QueryEscape(c.Query("q"))) // SINK',
    ),
    (
        "ssrf_request",
        SSRF,
        "gin",
        'req, _ := http.NewRequest("GET", c.Query("u"), nil) // SINK\nhttp.DefaultClient.Do(req)',
        'req, _ := http.NewRequest("POST", "http://svc.local/x", c.Request.Body) // SINK\nhttp.DefaultClient.Do(req)',
    ),
    (
        "ssrf_client",
        SSRF,
        "echo",
        'client := &http.Client{}\nclient.Post(c.QueryParam("u"), "text/plain", nil) // SINK\nreturn nil',
        'client := &http.Client{}\nclient.Post("http://svc.local/x", "text/plain", nil) // SINK\nreturn nil',
    ),
    (
        "xss_fprintf",
        XSS,
        "http",
        'fmt.Fprintf(w, "<h1>%s</h1>", r.FormValue("n")) // SINK',
        'fmt.Fprintf(w, "<h1>%s</h1>", html.EscapeString(r.FormValue("n"))) // SINK',
    ),
    (
        "xss_write",
        XSS,
        "http",
        "body, _ := io.ReadAll(r.Body)\nw.Write(body) // SINK",
        'w.Write([]byte("ok")) // SINK',
    ),
    (
        "xss_template_html",
        XSS,
        "gin",
        'out := template.HTML("<b>" + c.Query("n") + "</b>") // SINK\n_ = out',
        'out := template.HTML("<b>" + template.HTMLEscapeString(c.Query("n")) + "</b>") // SINK\n_ = out',
    ),
    (
        "xss_gin_data",
        XSS,
        "gin",
        'c.Data(200, "text/html", []byte(c.Query("n"))) // SINK',
        'n, _ := strconv.Atoi(c.Query("n"))\nc.Data(200, "text/html", []byte(strconv.Itoa(n))) // SINK',
    ),
    (
        "xss_echo_html",
        XSS,
        "echo",
        'return c.HTML(200, "<p>"+c.QueryParam("n")+"</p>") // SINK',
        'return c.HTML(200, "<p>"+html.EscapeString(c.QueryParam("n"))+"</p>") // SINK',
    ),
    (
        "redirect_http",
        REDIRECT,
        "http",
        'http.Redirect(w, r, r.FormValue("next"), http.StatusFound) // SINK',
        'http.Redirect(w, r, "/home", http.StatusFound) // SINK',
    ),
    (
        "redirect_gin",
        REDIRECT,
        "gin",
        'c.Redirect(302, c.Query("next")) // SINK',
        'c.Redirect(302, "/search?q="+url.QueryEscape(c.Query("next"))) // SINK',
    ),
    (
        "redirect_echo",
        REDIRECT,
        "echo",
        'return c.Redirect(302, c.QueryParam("u")) // SINK',
        'page, err := strconv.Atoi(c.QueryParam("u"))\nif err != nil {\n    return err\n}\nreturn c.Redirect(302, fmt.Sprintf("/p/%d", page)) // SINK',
    ),
    (
        "template_parse",
        TEMPLATE,
        "http",
        't := template.New("x")\nt.Parse("<p>" + r.FormValue("t") + "</p>") // SINK',
        't := template.New("x")\nt.Parse("<p>{{.}}</p>") // SINK',
    ),
    (
        "path_env_args",
        PATH,
        "http",
        "os.Remove(os.Args[1]) // SINK",
        'os.Remove(os.TempDir() + "/x") // SINK',
    ),
]
