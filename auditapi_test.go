package auditapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	authapi "github.com/SORNISITH/auth-api"
	dbconnector "github.com/SORNISITH/db-connector"
	"github.com/gin-gonic/gin"
)

type headerAuth struct{}

func (headerAuth) CurrentUser(c *gin.Context) (authapi.User, bool) {
	id := c.GetHeader("X-User")
	return authapi.User{ID: id}, id != ""
}
func (headerAuth) InjectUser() gin.HandlerFunc { return func(*gin.Context) {} }
func (a headerAuth) RequireAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		if _, ok := a.CurrentUser(c); !ok {
			c.AbortWithStatus(http.StatusUnauthorized)
		}
	}
}

func TestAudit(t *testing.T) {
	gin.SetMode(gin.TestMode)
	eachDatabase(t, func(t *testing.T, db *sql.DB, dialect, table string) {
		r := gin.New()
		m := New(Config{Router: r, Auth: headerAuth{}, DB: db, Dialect: dialect, Table: table, Admin: func(c *gin.Context) {
			if c.GetHeader("X-User") != "boss" {
				c.AbortWithStatus(403)
			}
		}})
		for range 2 {
			if err := New(Config{Auth: headerAuth{}, DB: db, Dialect: dialect, Table: table}).Init(); err != nil {
				t.Fatal(err)
			}
		}
		r.Use(m.Changes())
		if err := m.Init(); err != nil {
			t.Fatal(err)
		}
		r.GET("/items", func(c *gin.Context) {})
		r.PUT("/items/:id", func(c *gin.Context) {
			m.Log(c, "price changed", "item:"+c.Param("id"), map[string]any{"to": 800})
			c.Status(202)
		})
		r.POST("/reset/:token", func(c *gin.Context) {})
		do := func(user, method, path string) (int, []Entry, string) {
			t.Helper()
			q := httptest.NewRequest(method, path, strings.NewReader("password=x"))
			q.Header.Set("X-User", user)
			q.Header.Set("User-Agent", "bad\x00\xff"+strings.Repeat("ក", 300))
			w := httptest.NewRecorder()
			r.ServeHTTP(w, q)
			var out struct {
				Items []Entry
				Next  string
			}
			_ = json.Unmarshal(w.Body.Bytes(), &out)
			return w.Code, out.Items, out.Next
		}
		do("a", "GET", "/items")
		do("a", "PUT", "/items/42?key=secret")
		do("", "POST", "/reset/secret")
		do("", "POST", "/nothing")
		if code, _, _ := do("a", "GET", "/api/audit"); code != 403 {
			t.Error(code)
		}
		if code, _, _ := do("", "GET", "/api/audit/me"); code != 401 {
			t.Error(code)
		}
		if code, _, _ := do("boss", "GET", "/api/audit?cursor=x"); code != 400 {
			t.Error(code)
		}
		_, mine, _ := do("a", "GET", "/api/audit/me?user=boss")
		if len(mine) != 2 {
			t.Fatalf("%+v", mine)
		}
		seen, cursor := map[string]Entry{}, ""
		for range 3 {
			_, page, next := do("boss", "GET", "/api/audit?limit=1&cursor="+cursor)
			for _, e := range page {
				seen[e.Target] = e
			}
			cursor = next
		}
		put := seen["/items/42"]
		if len(seen) != 3 || cursor != "" || put.UserID != "a" || put.Status != 202 || put.IP == "" || seen["item:42"].Data["to"] != 800.0 {
			t.Errorf("%q %+v", cursor, seen)
		}
		if text := fmt.Sprintf("%+v", seen); strings.Contains(text, "secret") || strings.Contains(text, "password") {
			t.Error("a secret is saved", text)
		}
		if n, err := m.Clean(context.Background(), time.Hour); n != 0 || err != nil {
			t.Error(n, err)
		}
		if n, err := m.Clean(context.Background(), -time.Second); n != 3 || err != nil {
			t.Error(n, err)
		}
	})
}

// eachDatabase runs a test on SQLite, and on PostgreSQL and MySQL when they answer.
func eachDatabase(t *testing.T, test func(t *testing.T, db *sql.DB, dialect, table string)) {
	for name, dsn := range map[string]string{
		"sqlite":   filepath.Join(t.TempDir(), "test.db"),
		"postgres": env("DB_TEST_POSTGRES_DSN", "postgres://nzshare:nzshare@127.0.0.1:5432/nzshare?sslmode=disable"),
		"mysql":    env("DB_TEST_MYSQL_DSN", "nzshare:nzshare@tcp(127.0.0.1:3306)/nzshare?parseTime=true"),
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			db, err := dbconnector.Open(ctx, dbconnector.Config{Dialect: dbconnector.Dialect(name), DSN: dsn})
			if err != nil {
				if name == "sqlite" {
					t.Fatal(err)
				}
				t.Skip("no server: ", err)
			}
			table := fmt.Sprintf("nz_test_%d", time.Now().UnixNano()%1e10)
			t.Cleanup(func() {
				if _, err := db.DB.Exec("DROP TABLE IF EXISTS " + table); err != nil {
					t.Error(err)
				}
				db.Close()
			})
			test(t, db.DB, name, table)
		})
	}
}

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
