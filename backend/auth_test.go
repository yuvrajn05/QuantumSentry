package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestTokenRoundTrip(t *testing.T) {
	tok, err := generateToken(&User{Username: "alice", Role: "auditor"})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := parseToken(tok)
	if err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if claims.Username != "alice" || claims.Role != "auditor" {
		t.Errorf("got %s/%s, want alice/auditor", claims.Username, claims.Role)
	}
	if ttl := time.Until(claims.ExpiresAt.Time); ttl < 23*time.Hour || ttl > 24*time.Hour {
		t.Errorf("token TTL = %v, want about 24h", ttl)
	}
}

// signed builds a token with arbitrary claims, method and key.
func signed(t *testing.T, method jwt.SigningMethod, key interface{}, claims Claims) string {
	t.Helper()
	s, err := jwt.NewWithClaims(method, claims).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestParseTokenRejectsBadTokens(t *testing.T) {
	future := jwt.NewNumericDate(time.Now().Add(time.Hour))
	adminClaims := Claims{Username: "mallory", Role: "admin",
		RegisteredClaims: jwt.RegisteredClaims{ExpiresAt: future}}

	good, _ := generateToken(&User{Username: "bob", Role: "viewer"})
	parts := strings.Split(good, ".")

	tests := []struct {
		name  string
		token string
	}{
		{"empty", ""},
		{"garbage", "not.a.jwt"},
		{"wrong secret", signed(t, jwt.SigningMethodHS256, []byte("some-other-secret"), adminClaims)},
		{"expired", signed(t, jwt.SigningMethodHS256, jwtSecret, Claims{Username: "bob", Role: "viewer",
			RegisteredClaims: jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(time.Now().Add(-time.Minute))}})},
		// Classic attack: "alg":"none" with no signature.
		{"alg none", signed(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, adminClaims)},
		// Payload changed to role=admin but the original signature kept.
		{"tampered payload", parts[0] + "." +
			strings.Split(signed(t, jwt.SigningMethodHS256, []byte("x"), adminClaims), ".")[1] + "." + parts[2]},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if claims, err := parseToken(tc.token); err == nil {
				t.Errorf("token accepted (claims %+v), want rejection", claims)
			}
		})
	}
}

func TestLogin(t *testing.T) {
	r := setupRouter()
	tests := []struct {
		name string
		body string
		want int
	}{
		{"admin ok", `{"username":"admin","password":"` + adminPW + `"}`, http.StatusOK},
		{"wrong password", `{"username":"admin","password":"nope"}`, http.StatusUnauthorized},
		{"unknown user", `{"username":"eve","password":"x"}`, http.StatusUnauthorized},
		{"missing password", `{"username":"admin"}`, http.StatusBadRequest},
		{"not json", `admin:pw`, http.StatusBadRequest},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if w := doRequest(t, r, "POST", "/auth/login", "", tc.body); w.Code != tc.want {
				t.Errorf("status %d, want %d (body %s)", w.Code, tc.want, w.Body)
			}
		})
	}
}

func TestAuthMiddleware(t *testing.T) {
	r := setupRouter()
	viewer := login(t, r, "viewer", viewerPW)

	tests := []struct {
		name   string
		header string
		want   int
	}{
		{"no header", "", http.StatusUnauthorized},
		{"not bearer", "Basic dmlld2VyOng=", http.StatusUnauthorized},
		{"bad token", "Bearer abc.def.ghi", http.StatusUnauthorized},
		{"valid token", "Bearer " + viewer, http.StatusOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := doRequestWithHeader(t, r, "/auth/me", tc.header)
			if req.Code != tc.want {
				t.Errorf("status %d, want %d", req.Code, tc.want)
			}
		})
	}
}

func doRequestWithHeader(t *testing.T, r http.Handler, path, authHeader string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}
