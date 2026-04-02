package api

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type AuthConfig struct {
	Username  string
	Password  string
	JWTSecret string
	TokenTTL  time.Duration
	Issuer    string
}

type authLoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type authLoginResponse struct {
	AccessToken string `json:"accessToken"`
	TokenType   string `json:"tokenType"`
	ExpiresAt   string `json:"expiresAt"`
}

type authClaims struct {
	Username string `json:"username"`
	jwt.RegisteredClaims
}

func (s *Server) validateCredentials(username, password string) bool {
	incomingUser := strings.TrimSpace(username)
	expectedUser := strings.TrimSpace(s.auth.Username)

	if incomingUser == "" || expectedUser == "" || s.auth.Password == "" {
		return false
	}

	userMatch := subtle.ConstantTimeCompare([]byte(incomingUser), []byte(expectedUser)) == 1
	passMatch := subtle.ConstantTimeCompare([]byte(password), []byte(s.auth.Password)) == 1
	return userMatch && passMatch
}

func (s *Server) issueAccessToken(username string) (string, time.Time, error) {
	now := time.Now().UTC()
	expiresAt := now.Add(s.auth.TokenTTL)

	claims := authClaims{
		Username: username,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   username,
			Issuer:    s.auth.Issuer,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString([]byte(s.auth.JWTSecret))
	if err != nil {
		return "", time.Time{}, err
	}

	return tokenString, expiresAt, nil
}

func (s *Server) authorizeRequest(r *http.Request) error {
	if username, password, ok := r.BasicAuth(); ok {
		if s.validateCredentials(username, password) {
			return nil
		}
		return errors.New("invalid basic auth credentials")
	}

	tokenString, err := extractBearerToken(r.Header.Get("Authorization"))
	if err != nil {
		return err
	}

	_, err = jwt.ParseWithClaims(tokenString, &authClaims{}, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return []byte(s.auth.JWTSecret), nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithIssuer(s.auth.Issuer), jwt.WithExpirationRequired())
	if err != nil {
		return err
	}

	return nil
}

func extractBearerToken(value string) (string, error) {
	raw := strings.TrimSpace(value)
	if raw == "" {
		return "", errors.New("missing authorization header")
	}

	parts := strings.SplitN(raw, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", errors.New("invalid authorization header")
	}

	token := strings.TrimSpace(parts[1])
	if token == "" {
		return "", errors.New("missing bearer token")
	}

	return token, nil
}
