package security

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"cyberstrike-ai/internal/database"

	"github.com/google/uuid"
)

// EnvAdminPassword 首次初始化内置 admin 时使用的密码。未设置则随机生成并只打印一次。
const EnvAdminPassword = "CYBERSTRIKE_ADMIN_PASSWORD"

// Predefined errors for authentication operations.
var (
	ErrInvalidPassword = errors.New("invalid password")
)

// Session represents an authenticated user session.
type Session struct {
	Token            string
	ExpiresAt        time.Time
	UserID           string
	Username         string
	DisplayName      string
	Roles            []string
	Permissions      map[string]bool
	PermissionScopes map[string]string
	Scope            string
	userUpdatedAt    time.Time
}

type sessionDigest = [sha256.Size]byte

func tokenDigest(token string) sessionDigest { return sha256.Sum256([]byte(token)) }

// AuthManager manages password-based authentication and session lifecycle.
type AuthManager struct {
	sessionDuration time.Duration
	db              *database.DB

	mu       sync.RWMutex
	sessions map[sessionDigest]Session
	// Changes when cached authorization is revoked, including while a login
	// is resolving access outside mu.
	accessVersion uint64
}

// NewAuthManager creates a new AuthManager instance.
func NewAuthManager(sessionDurationHours int) *AuthManager {
	if sessionDurationHours <= 0 {
		sessionDurationHours = 12
	}

	return &AuthManager{
		sessionDuration: time.Duration(sessionDurationHours) * time.Hour,
		sessions:        make(map[sessionDigest]Session),
	}
}

// AttachRBACStore enables multi-user RBAC authentication. When no users exist yet,
// it bootstraps the built-in admin account and returns the generated initial password.
func (a *AuthManager) AttachRBACStore(db *database.DB) (generatedAdminPassword string, err error) {
	if db == nil {
		return "", errors.New("database is required for authentication")
	}

	needsAdminPassword, err := db.RBACNeedsAdminPassword()
	if err != nil {
		return "", err
	}

	adminPasswordHash := ""
	if needsAdminPassword {
		generatedAdminPassword, err = initialAdminPassword()
		if err != nil {
			return "", err
		}
		adminPasswordHash, err = HashPassword(generatedAdminPassword)
		if err != nil {
			return "", err
		}
	}

	if err := db.BootstrapRBAC(adminPasswordHash, PermissionCatalog); err != nil {
		return "", err
	}

	a.mu.Lock()
	a.db = db
	a.mu.Unlock()
	return generatedAdminPassword, nil
}

func initialAdminPassword() (string, error) {
	configured := strings.TrimSpace(os.Getenv(EnvAdminPassword))
	if configured == "" {
		return GenerateStrongPassword(24)
	}
	if len(configured) < 8 {
		return "", fmt.Errorf("%s must be at least 8 characters", EnvAdminPassword)
	}
	return configured, nil
}

// Authenticate validates the password and creates a new session.
func (a *AuthManager) Authenticate(username, password string) (string, time.Time, error) {
	for {
		a.mu.RLock()
		version := a.accessVersion
		a.mu.RUnlock()
		session, err := a.authenticateSession(username, password)
		if err != nil {
			return "", time.Time{}, err
		}
		if a.publishSession(session, version) {
			return session.Token, session.ExpiresAt, nil
		}
	}
}

// publishSession rejects a snapshot resolved across an authorization revocation.
func (a *AuthManager) publishSession(session Session, version uint64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.accessVersion != version {
		return false
	}
	digest := tokenDigest(session.Token)
	session.Token = ""
	a.sessions[digest] = session
	return true
}

func (a *AuthManager) authenticateSession(username, password string) (Session, error) {
	token := uuid.NewString()
	expiresAt := time.Now().Add(a.sessionDuration)

	a.mu.RLock()
	db := a.db
	a.mu.RUnlock()
	if db == nil {
		return Session{}, errors.New("authentication store is not configured")
	}

	username = strings.TrimSpace(strings.ToLower(username))
	if username == "" {
		username = "admin"
	}
	user, err := db.GetRBACUserByUsername(username)
	if err != nil {
		if err == sql.ErrNoRows {
			return Session{}, ErrInvalidPassword
		}
		return Session{}, err
	}
	if !user.Enabled || !VerifyPasswordHash(password, user.PasswordHash) {
		return Session{}, ErrInvalidPassword
	}
	access, err := db.ResolveRBACAccess(user.ID)
	if err != nil {
		return Session{}, err
	}
	if !access.User.Enabled || access.User.PasswordHash != user.PasswordHash {
		return Session{}, ErrInvalidPassword
	}
	session := sessionForAccess(access, expiresAt)
	session.Token = token
	return session, nil
}

func sessionForAccess(access *database.RBACAccess, expiresAt time.Time) Session {
	roleIDs := make([]string, 0, len(access.Roles))
	for _, role := range access.Roles {
		roleIDs = append(roleIDs, role.ID)
	}
	return Session{
		ExpiresAt:        expiresAt,
		UserID:           access.User.ID,
		Username:         access.User.Username,
		DisplayName:      access.User.DisplayName,
		Roles:            roleIDs,
		Permissions:      access.Permissions,
		PermissionScopes: access.PermissionScopes,
		Scope:            access.Scope,
		userUpdatedAt:    access.User.UpdatedAt,
	}
}

func (s Session) ScopeFor(permission string) string {
	if scope := strings.TrimSpace(s.PermissionScopes[strings.TrimSpace(permission)]); scope != "" {
		return scope
	}
	return strings.TrimSpace(s.Scope)
}

// IssueExternalSession 为主平台账号签发本机会话。权限由调用方按主平台角色算好。
func (a *AuthManager) IssueExternalSession(session Session) (string, time.Time, error) {
	if strings.TrimSpace(session.UserID) == "" || strings.TrimSpace(session.Username) == "" {
		return "", time.Time{}, errors.New("external account is incomplete")
	}
	if session.Token == "" {
		session.Token = uuid.NewString()
	}
	if session.ExpiresAt.IsZero() {
		session.ExpiresAt = time.Now().Add(a.sessionDuration)
	}
	if session.Permissions == nil {
		session.Permissions = map[string]bool{}
	}
	token := session.Token
	expiresAt := session.ExpiresAt
	for {
		a.mu.RLock()
		version := a.accessVersion
		a.mu.RUnlock()
		if a.publishSession(session, version) {
			return token, expiresAt, nil
		}
	}
}

// ReplaceExternalSession 用同一令牌刷新主平台账号的权限。
func (a *AuthManager) ReplaceExternalSession(token string, next Session) bool {
	token = strings.TrimSpace(token)
	if token == "" {
		return false
	}
	digest := tokenDigest(token)
	a.mu.Lock()
	defer a.mu.Unlock()
	current, ok := a.sessions[digest]
	if !ok || time.Now().After(current.ExpiresAt) {
		return false
	}
	next.ExpiresAt = current.ExpiresAt
	next.Token = ""
	if next.Permissions == nil {
		next.Permissions = map[string]bool{}
	}
	a.sessions[digest] = next
	return true
}

// SessionForMakise 把主平台账号转换成内存会话。过期时间由签发函数补上。
func SessionForMakise(identity MakiseIdentity) (Session, error) {
	permissions, scope, err := PermissionsForMakiseRole(identity.Role)
	if err != nil {
		return Session{}, err
	}
	return Session{
		UserID:      identity.ID,
		Username:    identity.Username,
		DisplayName: identity.Username,
		Roles:       []string{MakiseRoleLabel(identity.Role)},
		Permissions: permissions,
		Scope:       scope,
	}, nil
}

// ValidateToken checks whether the provided token is still valid.
func (a *AuthManager) ValidateToken(token string) (Session, bool) {
	if strings.TrimSpace(token) == "" {
		return Session{}, false
	}

	digest := tokenDigest(token)
	a.mu.RLock()
	session, ok := a.sessions[digest]
	a.mu.RUnlock()
	if !ok {
		return Session{}, false
	}

	if time.Now().After(session.ExpiresAt) {
		a.mu.Lock()
		delete(a.sessions, digest)
		a.mu.Unlock()
		return Session{}, false
	}

	session.Token = token
	return session, true
}

// CheckPassword verifies whether the provided password matches the current password.
func (a *AuthManager) CheckPassword(password string) bool {
	return a.CheckUserPassword("admin", password)
}

// CheckUserPassword verifies whether the provided password matches a user.
func (a *AuthManager) CheckUserPassword(username, password string) bool {
	a.mu.RLock()
	db := a.db
	a.mu.RUnlock()
	if db == nil {
		return false
	}
	user, err := db.GetRBACUserByUsername(username)
	if err != nil {
		return false
	}
	return VerifyPasswordHash(password, user.PasswordHash)
}

func (a *AuthManager) UpdateUserPassword(userID, password string) error {
	password = strings.TrimSpace(password)
	if password == "" {
		return errors.New("auth password must be configured")
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	a.mu.RLock()
	db := a.db
	a.mu.RUnlock()
	if db == nil {
		return errors.New("authentication store is not configured")
	}
	if err := db.UpdateRBACUserPassword(userID, hash); err != nil {
		return err
	}
	a.mu.Lock()
	a.accessVersion++
	for token, session := range a.sessions {
		if session.UserID == userID {
			delete(a.sessions, token)
		}
	}
	a.mu.Unlock()
	return nil
}

// RevokeToken invalidates the specified token.
func (a *AuthManager) RevokeToken(token string) {
	if strings.TrimSpace(token) == "" {
		return
	}

	a.mu.Lock()
	delete(a.sessions, tokenDigest(token))
	a.mu.Unlock()
}

func (a *AuthManager) RevokeUserSessions(userID string) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return
	}
	a.mu.Lock()
	a.accessVersion++
	for token, session := range a.sessions {
		if session.UserID == userID {
			delete(a.sessions, token)
		}
	}
	a.mu.Unlock()
}

// RevokeRoleSessions invalidates only snapshots containing the changed role.
// Matching the session snapshot also works after the role has been deleted.
func (a *AuthManager) RevokeRoleSessions(roleID string) {
	roleID = strings.TrimSpace(roleID)
	if roleID == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.accessVersion++
	for token, session := range a.sessions {
		for _, id := range session.Roles {
			if id == roleID {
				delete(a.sessions, token)
				break
			}
		}
	}
}

func (a *AuthManager) RevokeAllSessions() {
	a.mu.Lock()
	a.accessVersion++
	a.sessions = make(map[sessionDigest]Session)
	a.mu.Unlock()
}

// SessionDurationHours returns the configured session duration in hours.
func (a *AuthManager) SessionDurationHours() int {
	return int(a.sessionDuration / time.Hour)
}

func allPermissions() map[string]bool {
	out := make(map[string]bool, len(PermissionCatalog))
	for key := range PermissionCatalog {
		out[key] = true
	}
	return out
}
