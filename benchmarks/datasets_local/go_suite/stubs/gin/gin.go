// Package gin is a type-only stub of the gin API used by this suite.
package gin

// Context mirrors the request context methods the cases call.
type Context struct{}

func (c *Context) Query(key string) string                     { return key }
func (c *Context) Param(key string) string                     { return key }
func (c *Context) PostForm(key string) string                  { return key }
func (c *Context) ShouldBindJSON(obj any) error                { return nil }
func (c *Context) Data(code int, contentType string, b []byte) {}
func (c *Context) Redirect(code int, location string)          {}
