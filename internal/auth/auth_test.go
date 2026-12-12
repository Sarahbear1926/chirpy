package auth

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestHashAndCheckPassword(t *testing.T) {
	hash, err := HashPassword("04234")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if hash == "04234" {
		t.Fatal("hash must not equal the plain password")
	}

	ok, err := CheckPasswordHash("04234", hash)
	if err != nil || !ok {
		t.Fatalf("expected matching password, got ok=%v err=%v", ok, err)
	}

	ok, err = CheckPasswordHash("wrong", hash)
	if err != nil || ok {
		t.Fatalf("expected mismatch, got ok=%v err=%v", ok, err)
	}
}

func TestJWT(t *testing.T) {
	id := uuid.New()

	token, err := MakeJWT(id, "secret", time.Hour)
	if err != nil {
		t.Fatalf("MakeJWT: %v", err)
	}
	got, err := ValidateJWT(token, "secret")
	if err != nil || got != id {
		t.Fatalf("expected %v, got %v err=%v", id, got, err)
	}

	if _, err := ValidateJWT(token, "other-secret"); err == nil {
		t.Fatal("expected error for wrong secret")
	}

	expired, err := MakeJWT(id, "secret", -time.Minute)
	if err != nil {
		t.Fatalf("MakeJWT: %v", err)
	}
	if _, err := ValidateJWT(expired, "secret"); err == nil {
		t.Fatal("expected error for expired token")
	}
}

func TestGetBearerToken(t *testing.T) {
	tests := []struct {
		name    string
		header  string
		want    string
		wantErr bool
	}{
		{"valid", "Bearer abc123", "abc123", false},
		{"extra whitespace", "Bearer   abc123  ", "abc123", false},
		{"missing", "", "", true},
		{"wrong scheme", "Basic abc123", "", true},
		{"no token", "Bearer", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := http.Header{}
			if tt.header != "" {
				h.Set("Authorization", tt.header)
			}
			got, err := GetBearerToken(h)
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Fatalf("got %q err=%v, want %q wantErr=%v", got, err, tt.want, tt.wantErr)
			}
		})
	}
}

func TestGetAPIKey(t *testing.T) {
	tests := []struct {
		name    string
		header  string
		want    string
		wantErr bool
	}{
		{"valid", "ApiKey abc123", "abc123", false},
		{"extra whitespace", "ApiKey   abc123  ", "abc123", false},
		{"missing", "", "", true},
		{"wrong scheme", "Bearer abc123", "", true},
		{"no key", "ApiKey", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := http.Header{}
			if tt.header != "" {
				h.Set("Authorization", tt.header)
			}
			got, err := GetAPIKey(h)
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Fatalf("got %q err=%v, want %q wantErr=%v", got, err, tt.want, tt.wantErr)
			}
		})
	}
}
