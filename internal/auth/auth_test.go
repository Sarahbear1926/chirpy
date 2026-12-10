package auth

import "testing"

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
