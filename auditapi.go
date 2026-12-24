// Package auditapi:
//
//	audit := auditapi.New(auditapi.Config{Router: r, Auth: auth, DB: db.DB, Dialect: string(db.Dialect), Admin: perms.Require("audit", "manage")})
//	err := audit.Init()
//	r.Use(audit.Changes()) // saves every POST, PUT, PATCH and DELETE
//	audit.Log(c, "price changed", "product:42", map[string]any{"from": 900, "to": 800})
//
// Routes: GET /api/audit  GET /api/audit/me
package auditapi

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	authapi "github.com/SORNISITH/auth-api"
	"github.com/gin-gonic/gin"
)

// Config [Public]: settings and dependencies.
type Config struct {
	Router  gin.IRouter             // r, or nil -> no routes
	Auth    authapi.Authenticator   // required
	DB      *sql.DB                 // required
	Dialect string                  // "sqlite" (default) | "postgres" | "mysql"
	Table   string                  // "nz_audit" (default)
	Prefix  string                  // "/api/audit" (default)
	Admin   gin.HandlerFunc         // perms.Require("audit", "manage"); nil -> only /me
	Skip    func(*gin.Context) bool // true -> Changes does not save this request
	Logger  *slog.Logger            // slog.Default() (default)
}

// Entry [Public]: one saved event.
type Entry struct {
	ID        string         `json:"id"`
	UserID    string         `json:"user_id"`
	Action    string         `json:"action"` // "login", "POST /api/files"
	Target    string         `json:"target"` // "product:42", "/api/files"
	Status    int            `json:"status"` // HTTP status, 0 without one
	IP        string         `json:"ip"`
	Agent     string         `json:"agent"`
	Data      map[string]any `json:"data"`
	CreatedAt time.Time      `json:"created_at"`
}

// Filter [Public]: which events to list.
type Filter struct {
	UserID string // "" -> everyone
	Action string // "login", "" -> all
	Target string // "product:42", "" -> all
	Cursor string // next of the page before
	Limit  int    // 50 (default), 200 at most
}

// Module [Public]: remembers who did what.
type Module struct{ config Config }

var tableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,50}$`)

// New [Public]: creates the module.
func New(config Config) *Module {
	if config.Dialect == "" {
		config.Dialect = "sqlite"
	}
	if config.Table == "" {
		config.Table = "nz_audit"
	}
	if config.Prefix == "" {
		config.Prefix = "/api/audit"
	}
	if config.Logger == nil {
		config.Logger = slog.Default()
	}
	return &Module{config: config}
}

// Init [Public]: creates the table and mounts the routes.
func (m *Module) Init() error {
	c := m.config
	if c.Auth == nil || c.DB == nil {
		return errors.New("audit-api: Auth and DB are required")
	}
	if !tableName.MatchString(c.Table) {
		return fmt.Errorf("audit-api: wrong Table %q", c.Table)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	inline := ""
	if c.Dialect == "mysql" {
		inline = ", INDEX {t}_time (created_at, id), INDEX {t}_user (user_id, created_at), INDEX {t}_target (target, created_at)"
	}
	queries := []string{"CREATE TABLE IF NOT EXISTS {t} (id VARCHAR(40) PRIMARY KEY, user_id VARCHAR(191) NOT NULL, action VARCHAR(191) NOT NULL, target VARCHAR(191) NOT NULL, status INTEGER NOT NULL, ip VARCHAR(45) NOT NULL, agent VARCHAR(255) NOT NULL, data TEXT NOT NULL, created_at BIGINT NOT NULL" + inline + ")"}
	if c.Dialect != "mysql" {
		queries = append(queries, "CREATE INDEX IF NOT EXISTS {t}_time ON {t} (created_at, id)", "CREATE INDEX IF NOT EXISTS {t}_user ON {t} (user_id, created_at)", "CREATE INDEX IF NOT EXISTS {t}_target ON {t} (target, created_at)")
	}
	for _, query := range queries {
		if _, err := c.DB.ExecContext(ctx, m.sql(query)); err != nil {
			return fmt.Errorf("audit-api: create table: %w", err)
		}
	}
	if c.Router == nil {
		return nil
	}
	c.Router.GET(c.Prefix+"/me", c.Auth.RequireAuth(), m.handleMe)
	if c.Admin != nil {
		c.Router.GET(c.Prefix, c.Auth.RequireAuth(), c.Admin, m.handleList)
	}
	return nil
}

// Add [Public]: saves an event.
func (m *Module) Add(ctx context.Context, e Entry) error {
	if e.Data == nil {
		e.Data = map[string]any{}
	}
	data, err := json.Marshal(e.Data)
	if err != nil {
		return err
	}
	if len(data) > 60_000 {
		return errors.New("audit-api: Data is too big")
	}
	_, err = m.config.DB.ExecContext(ctx, m.sql("INSERT INTO {t} (id, user_id, action, target, status, ip, agent, data, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"),
		rand.Text(), clean(e.UserID, 191), clean(e.Action, 191), clean(e.Target, 191), e.Status, clean(e.IP, 45), clean(e.Agent, 255), string(data), time.Now().UnixMilli())
	return err
}

// Log [Public]: saves an event of the signed-in user; a failure goes to the logger only.
func (m *Module) Log(c *gin.Context, action, target string, data map[string]any) {
	user, _ := m.config.Auth.CurrentUser(c)
	m.LogUser(c, user, action, target, data)
}

// LogUser [Public]: like Log for a given user, for authapi.Config{OnLogin}.
func (m *Module) LogUser(c *gin.Context, user authapi.User, action, target string, data map[string]any) {
	m.save(c, Entry{UserID: user.ID, Action: action, Target: target, Data: data})
}

// save [Private]: adds the address and browser of the request.
func (m *Module) save(c *gin.Context, e Entry) {
	e.IP, e.Agent = c.ClientIP(), c.Request.UserAgent()
	// The event is saved even when the browser is gone.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), 5*time.Second)
	defer cancel()
	if err := m.Add(ctx, e); err != nil {
		m.config.Logger.Error("audit-api: event not saved", "action", e.Action, "error", err)
	}
}

// Changes [Public]: saves every POST, PUT, PATCH and DELETE with its status, never the body or the query.
func (m *Module) Changes() gin.HandlerFunc {
	return func(c *gin.Context) {
		switch c.Request.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		default:
			return
		}
		// Before the handler, because a logout or a deleted account has no user after it.
		user, _ := m.config.Auth.CurrentUser(c)
		c.Next()
		if c.FullPath() == "" || m.config.Skip != nil && m.config.Skip(c) {
			return
		}
		// Path parts can be secret, such as a reset token: only the route is saved, and :id.
		target := c.FullPath()
		if id := c.Param("id"); id != "" {
			target = strings.Replace(target, ":id", id, 1)
		}
		m.save(c, Entry{UserID: user.ID, Action: c.Request.Method + " " + c.FullPath(), Target: target, Status: c.Writer.Status()})
	}
}

// List [Public]: returns a page of events, newest first, and the cursor of the next page or "".
func (m *Module) List(ctx context.Context, f Filter) ([]Entry, string, error) {
	where, args := "1 = 1", []any{}
	for _, field := range [][2]string{{"user_id", f.UserID}, {"action", f.Action}, {"target", f.Target}} {
		if field[1] != "" {
			where += " AND " + field[0] + " = ?"
			args = append(args, field[1])
		}
	}
	if f.Cursor != "" {
		before, id, _ := strings.Cut(f.Cursor, "_")
		at, err := strconv.ParseInt(before, 10, 64)
		if err != nil {
			return nil, "", errCursor
		}
		where += " AND (created_at < ? OR created_at = ? AND id < ?)"
		args = append(args, at, at, id)
	}
	if f.Limit <= 0 {
		f.Limit = 50
	}
	f.Limit = min(f.Limit, 200)
	rows, err := m.config.DB.QueryContext(ctx, m.sql(fmt.Sprintf("SELECT id, user_id, action, target, status, ip, agent, data, created_at FROM {t} WHERE %s ORDER BY created_at DESC, id DESC LIMIT %d", where, f.Limit+1)), args...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	all := []Entry{}
	for rows.Next() {
		var e Entry
		var data string
		var created int64
		if err := rows.Scan(&e.ID, &e.UserID, &e.Action, &e.Target, &e.Status, &e.IP, &e.Agent, &data, &created); err != nil {
			return nil, "", err
		}
		if err := json.Unmarshal([]byte(data), &e.Data); err != nil {
			return nil, "", err
		}
		e.CreatedAt = time.UnixMilli(created).UTC()
		all = append(all, e)
	}
	if err := rows.Err(); err != nil || len(all) <= f.Limit {
		return all, "", err
	}
	last := all[f.Limit-1]
	return all[:f.Limit], fmt.Sprintf("%d_%s", last.CreatedAt.UnixMilli(), last.ID), nil
}

var errCursor = errors.New("wrong cursor")

// Clean [Public]: deletes events that are older than this, returns how many.
func (m *Module) Clean(ctx context.Context, older time.Duration) (int64, error) {
	result, err := m.config.DB.ExecContext(ctx, m.sql("DELETE FROM {t} WHERE created_at < ?"), time.Now().Add(-older).UnixMilli())
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// DeleteUser [Public]: deletes the events of a user, for authapi.Config{OnDelete}.
func (m *Module) DeleteUser(ctx context.Context, userID string) error {
	_, err := m.config.DB.ExecContext(ctx, m.sql("DELETE FROM {t} WHERE user_id = ?"), userID)
	return err
}

// handleMe [Route]: GET /api/audit/me
func (m *Module) handleMe(c *gin.Context) {
	user, ok := m.config.Auth.CurrentUser(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"authenticated": false})
		return
	}
	m.answer(c, user.ID)
}

// handleList [Route]: GET /api/audit
func (m *Module) handleList(c *gin.Context) { m.answer(c, c.Query("user")) }

// answer [Private]: writes a page of events.
func (m *Module) answer(c *gin.Context, userID string) {
	limit, _ := strconv.Atoi(c.Query("limit"))
	all, next, err := m.List(c.Request.Context(), Filter{UserID: userID, Action: c.Query("action"), Target: c.Query("target"), Cursor: c.Query("cursor"), Limit: limit})
	switch {
	case errors.Is(err, errCursor):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case err != nil:
		m.config.Logger.Error("audit-api: list", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not read the events"})
	default:
		c.JSON(http.StatusOK, gin.H{"items": all, "next": next})
	}
}

// sql [Private]: sets the table name and the placeholders of the database.
func (m *Module) sql(query string) string {
	query = strings.ReplaceAll(query, "{t}", m.config.Table)
	if m.config.Dialect != "postgres" {
		return query
	}
	for n := 1; strings.Contains(query, "?"); n++ {
		query = strings.Replace(query, "?", "$"+strconv.Itoa(n), 1)
	}
	return query
}

// clean [Private]: cuts a text and removes bytes that a database refuses.
func clean(text string, most int) string {
	letters := []rune(strings.ReplaceAll(strings.ToValidUTF8(text, ""), "\x00", ""))
	return string(letters[:min(len(letters), most)])
}
