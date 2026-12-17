package security

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"cyberstrike-ai/internal/database"
)

const (
	MakiseRoleAdministrator = "administrator"
	MakiseRolePowerUser     = "power_user"
	MakiseRoleUser          = "user"
	makiseSessionCookie     = "makise_session"
)

// MakiseIdentity 是主平台登录后的账号。权限只由 Role 决定。
type MakiseIdentity struct {
	ID                 string
	Username           string
	Role               string
	MustChangePassword bool
}

// LoginMakise 用主平台账号校验用户名和密码。
func LoginMakise(ctx context.Context, baseURL, username, password string) (MakiseIdentity, error) {
	body, err := json.Marshal(map[string]string{
		"username": strings.TrimSpace(username),
		"password": password,
	})
	if err != nil {
		return MakiseIdentity{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/v1/auth/login", bytes.NewReader(body))
	if err != nil {
		return MakiseIdentity{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := makiseHTTP().Do(req)
	if err != nil {
		return MakiseIdentity{}, fmt.Errorf("无法连接主平台: %w", err)
	}
	defer resp.Body.Close()
	return decodeMakiseUser(resp, "用户名或密码错误")
}

// SessionMakise 用主平台会话 Cookie 读取当前用户。
func SessionMakise(ctx context.Context, baseURL, sessionToken string) (MakiseIdentity, error) {
	sessionToken = strings.TrimSpace(sessionToken)
	if sessionToken == "" {
		return MakiseIdentity{}, fmt.Errorf("主平台未登录")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/api/v1/auth/me", nil)
	if err != nil {
		return MakiseIdentity{}, err
	}
	req.AddCookie(&http.Cookie{Name: makiseSessionCookie, Value: sessionToken})
	resp, err := makiseHTTP().Do(req)
	if err != nil {
		return MakiseIdentity{}, fmt.Errorf("无法连接主平台: %w", err)
	}
	defer resp.Body.Close()
	return decodeMakiseUser(resp, "主平台登录已失效")
}

// ChangeMakisePassword 用主平台账号修改密码。
func ChangeMakisePassword(ctx context.Context, baseURL, username, current, next string) error {
	identity, cookie, err := loginMakiseCookie(ctx, baseURL, username, current)
	if err != nil {
		return err
	}
	if identity.MustChangePassword && strings.TrimSpace(next) == "" {
		return fmt.Errorf("请先在主平台修改密码")
	}
	body, err := json.Marshal(map[string]string{
		"current_password": current,
		"new_password":     next,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/v1/auth/change-password", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	resp, err := makiseHTTP().Do(req)
	if err != nil {
		return fmt.Errorf("无法连接主平台: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s", makiseErrorMessage(resp))
	}
	return nil
}

func loginMakiseCookie(ctx context.Context, baseURL, username, password string) (MakiseIdentity, *http.Cookie, error) {
	body, err := json.Marshal(map[string]string{
		"username": strings.TrimSpace(username),
		"password": password,
	})
	if err != nil {
		return MakiseIdentity{}, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/v1/auth/login", bytes.NewReader(body))
	if err != nil {
		return MakiseIdentity{}, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := makiseHTTP().Do(req)
	if err != nil {
		return MakiseIdentity{}, nil, fmt.Errorf("无法连接主平台: %w", err)
	}
	defer resp.Body.Close()
	identity, err := decodeMakiseUser(resp, "用户名或密码错误")
	if err != nil {
		return MakiseIdentity{}, nil, err
	}
	for _, cookie := range resp.Cookies() {
		if cookie.Name == makiseSessionCookie && cookie.Value != "" {
			return identity, cookie, nil
		}
	}
	return MakiseIdentity{}, nil, fmt.Errorf("主平台没有返回会话")
}

func decodeMakiseUser(resp *http.Response, unauthorized string) (MakiseIdentity, error) {
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return MakiseIdentity{}, err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		if unauthorized == "" {
			unauthorized = "用户名或密码错误"
		}
		return MakiseIdentity{}, fmt.Errorf("%s", unauthorized)
	}
	if resp.StatusCode >= 300 {
		return MakiseIdentity{}, fmt.Errorf("%s", makiseMessage(raw, "主平台拒绝了这次登录"))
	}
	var body struct {
		User struct {
			ID                 string `json:"id"`
			Username           string `json:"username"`
			Role               string `json:"role"`
			MustChangePassword bool   `json:"must_change_password"`
		} `json:"user"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return MakiseIdentity{}, fmt.Errorf("主平台返回了无法识别的账号信息")
	}
	identity := MakiseIdentity{
		ID:                 strings.TrimSpace(body.User.ID),
		Username:           strings.TrimSpace(body.User.Username),
		Role:               strings.TrimSpace(body.User.Role),
		MustChangePassword: body.User.MustChangePassword,
	}
	if identity.ID == "" || identity.Username == "" || identity.Role == "" {
		return MakiseIdentity{}, fmt.Errorf("主平台没有返回完整账号")
	}
	return identity, nil
}

func makiseMessage(raw []byte, fallback string) string {
	var body struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &body) == nil && strings.TrimSpace(body.Error.Message) != "" {
		return strings.TrimSpace(body.Error.Message)
	}
	return fallback
}

func makiseErrorMessage(resp *http.Response) string {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return makiseMessage(raw, "主平台拒绝了这次操作")
}

func makiseHTTP() *http.Client {
	return &http.Client{Timeout: 10 * time.Second}
}

// MakiseRoleLabel 使用主平台的角色名称。
func MakiseRoleLabel(role string) string {
	switch strings.TrimSpace(role) {
	case MakiseRoleAdministrator:
		return "Administrator"
	case MakiseRolePowerUser:
		return "PowerUser"
	case MakiseRoleUser:
		return "User"
	default:
		return strings.TrimSpace(role)
	}
}

// PermissionsForMakiseRole 把主平台角色映射到本平台权限。
// Administrator 拥有全部功能；PowerUser 管理智能体和任务；User 只能对话。
func PermissionsForMakiseRole(role string) (map[string]bool, string, error) {
	switch strings.TrimSpace(role) {
	case MakiseRoleAdministrator:
		return clonePermissions(allPermissions()), database.RBACScopeAll, nil
	case MakiseRolePowerUser:
		return filterCatalog(powerUserPermissions), database.RBACScopeAll, nil
	case MakiseRoleUser:
		return filterCatalog(userPermissions), database.RBACScopeAll, nil
	default:
		return nil, "", fmt.Errorf("主平台角色无法识别")
	}
}

func filterCatalog(allow map[string]bool) map[string]bool {
	out := make(map[string]bool, len(allow))
	for key := range allow {
		if _, ok := PermissionCatalog[key]; ok {
			out[key] = true
		}
	}
	return out
}

func clonePermissions(in map[string]bool) map[string]bool {
	out := make(map[string]bool, len(in))
	for key, ok := range in {
		if ok {
			out[key] = true
		}
	}
	return out
}

// 与主平台 PowerUser 对齐：可管理智能体和任务，不能管理账号、配置和审计。
var powerUserPermissions = map[string]bool{
	"auth:self":           true,
	"dashboard:read":      true,
	"chat:read":           true,
	"chat:write":          true,
	"chat:delete":         true,
	"agent:execute":       true,
	"agent:local-execute": true,
	"agents:read":         true,
	"agents:write":        true,
	"agents:delete":       true,
	"tasks:read":          true,
	"tasks:write":         true,
	"tasks:delete":        true,
	"workflow:read":       true,
	"workflow:execute":    true,
	"hitl:read":           true,
	"hitl:write":          true,
	"notification:read":   true,
	"notification:write":  true,
	"files:read":          true,
	"files:write":         true,
	"files:delete":        true,
	"attackchain:read":    true,
	"attackchain:write":   true,
	"monitor:read":        true,
	"monitor:write":       true,
	"project:read":        true,
	"project:write":       true,
	"project:delete":      true,
	"mcp:execute":         true,
	"knowledge:read":      true,
	"skills:read":         true,
	"roles:read":          true,
}

// 与主平台 User 对齐：只能对话和查看自己的会话材料。
var userPermissions = map[string]bool{
	"auth:self":          true,
	"dashboard:read":     true,
	"chat:read":          true,
	"chat:write":         true,
	"notification:read":  true,
	"notification:write": true,
	"files:read":         true,
	"files:write":        true,
	"attackchain:read":   true,
	"project:read":       true,
	"monitor:read":       true,
}
