# audit-api: Who did what, and when

**[Example](https://sornisith.github.io/example/audit-api)**

Saves logins and changes in your app, with user, address and browser. Users see their own history, admins see everyone. Works with SQLite, PostgreSQL and MySQL.

## Configuration

```go
audit := auditapi.New(auditapi.Config{
	Router: r, Auth: auth, DB: db.DB, Dialect: string(db.Dialect),
	Admin: perms.Require("audit", "manage"),
})
err := audit.Init()
r.Use(audit.Changes()) // saves every POST, PUT, PATCH and DELETE of the routes after this line
```

### Config

| Field | Type | Default |
| --- | --- | --- |
| `Auth` | `authapi.Authenticator` | required |
| `DB` | `*sql.DB` | required |
| `Router` | `gin.IRouter` | none = no routes |
| `Dialect` | `string` | `"sqlite"`, `"postgres"`, `"mysql"` |
| `Table` | `string` | `"nz_audit"` |
| `Prefix` | `string` | `"/api/audit"` |
| `Admin` | `gin.HandlerFunc` | none = only `/me` |
| `Skip` | `func(*gin.Context) bool` | none; `true` = `Changes` does not save this request |
| `Logger` | `*slog.Logger` | `slog.Default()` |

## Custom

```go
audit.Log(c, "price changed", "product:42", map[string]any{"from": 900, "to": 800})

authapi.Config{
	OnLogin:  func(c *gin.Context, user authapi.User) { audit.LogUser(c, user, "login", "", nil) },
	OnDelete: func(ctx context.Context, user authapi.User) error { return audit.DeleteUser(ctx, user.ID) },
}

jobs.Every("clean audit", 24*time.Hour, func(ctx context.Context) error {
	_, err := audit.Clean(ctx, 365*24*time.Hour)
	return err
})
```

## API

- `auditapi.New(config Config) *Module`, `(m *Module) Init() error`, `Changes() gin.HandlerFunc`
- `Log(c, action, target, data)`, `LogUser(c, user, action, target, data)`: a failure goes to the logger
- `Add(ctx, Entry) error`
- `List(ctx, Filter) (page []Entry, next string, err error)`
- `Clean(ctx, older time.Duration) (int64, error)`, `DeleteUser(ctx, userID) error`

## Endpoints

| Method | Path | Returns |
| --- | --- | --- |
| `GET` | `/api/audit/me?cursor=&limit=` | own events `{"items": [], "next": "cursor"}` |
| `GET` | `/api/audit?user=&action=&target=&cursor=&limit=` | events of everyone, needs `Admin` |

## Limits

- `Changes` never saves the body or the query of a request.
- Events hold the address and browser of a user: say so in your privacy page and use `Clean`.
