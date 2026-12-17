package security

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"cyberstrike-ai/internal/database"
)

func TestPermissionsForMakiseRole(t *testing.T) {
	admin, scope, err := PermissionsForMakiseRole(MakiseRoleAdministrator)
	if err != nil || scope != database.RBACScopeAll || !admin["rbac:write"] || !admin["config:write"] {
		t.Fatalf("admin = scope %s err %v rbac %v", scope, err, admin["rbac:write"])
	}
	power, _, err := PermissionsForMakiseRole(MakiseRolePowerUser)
	if err != nil || !power["agents:write"] || !power["tasks:write"] || power["rbac:write"] || power["config:write"] {
		t.Fatalf("power user permissions = %#v err %v", power, err)
	}
	user, _, err := PermissionsForMakiseRole(MakiseRoleUser)
	if err != nil || !user["chat:write"] || user["agent:execute"] || user["agents:write"] || user["tasks:write"] {
		t.Fatalf("user permissions = %#v err %v", user, err)
	}
	if _, _, err := PermissionsForMakiseRole("other"); err == nil {
		t.Fatal("expected unknown role to fail")
	}
}

func TestLoginMakise(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/auth/login" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Username != "admin" || body.Password != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"unauthorized","message":"invalid username or password"}}`))
			return
		}
		http.SetCookie(w, &http.Cookie{Name: makiseSessionCookie, Value: "session-token"})
		_, _ = w.Write([]byte(`{"user":{"id":"u1","username":"admin","role":"administrator","must_change_password":false}}`))
	}))
	defer srv.Close()

	got, err := LoginMakise(context.Background(), srv.URL, "admin", "secret")
	if err != nil || got.ID != "u1" || got.Role != MakiseRoleAdministrator {
		t.Fatalf("login = %+v err %v", got, err)
	}
	if _, err := LoginMakise(context.Background(), srv.URL, "admin", "wrong"); err == nil {
		t.Fatal("expected bad password to fail")
	}
}

func TestSessionMakise(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(makiseSessionCookie)
		if err != nil || cookie.Value != "session-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"login required"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"user":{"id":"u2","username":"ada","role":"power_user"}}`))
	}))
	defer srv.Close()

	got, err := SessionMakise(context.Background(), srv.URL, "session-token")
	if err != nil || got.Username != "ada" || got.Role != MakiseRolePowerUser {
		t.Fatalf("session = %+v err %v", got, err)
	}
}
