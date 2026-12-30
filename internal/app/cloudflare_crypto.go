package app

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	cfEncVersionV1 = "v1"
	cfSaltSize     = 16
	cfNonceSize    = 12
	cfHKDFInfo     = "mailbucket-cloudflare-token-v1"
)

var errCloudflareDecrypt = errors.New("Cloudflare Token 解密失败（主密码可能已变更或密文损坏），请使用原主密码重新加密或在后台重新录入 Token")

func deriveCloudflareKey(masterKey string, salt []byte) ([]byte, error) {
	if masterKey == "" {
		return nil, errors.New("missing master key")
	}
	return hkdf.Key(sha256.New, []byte(masterKey), salt, cfHKDFInfo, 32)
}

func encryptCloudflareToken(masterKey, accountID, plaintext string) (string, error) {
	if masterKey == "" {
		return "", errors.New("missing master key")
	}
	if strings.TrimSpace(plaintext) == "" {
		return "", errors.New("empty cloudflare token")
	}
	salt := make([]byte, cfSaltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", err
	}
	nonce := make([]byte, cfNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	key, err := deriveCloudflareKey(masterKey, salt)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	aad := []byte("cf-token:" + cfEncVersionV1 + ":" + accountID)
	ciphertext := gcm.Seal(nil, nonce, []byte(plaintext), aad)
	blob := make([]byte, 0, cfSaltSize+cfNonceSize+len(ciphertext))
	blob = append(blob, salt...)
	blob = append(blob, nonce...)
	blob = append(blob, ciphertext...)
	return base64.RawStdEncoding.EncodeToString(blob), nil
}

func decryptCloudflareToken(masterKey, accountID, encVersion, encoded string) (string, error) {
	if encVersion != cfEncVersionV1 {
		return "", fmt.Errorf("unsupported cloudflare token encryption version: %q", encVersion)
	}
	if masterKey == "" {
		return "", errCloudflareDecrypt
	}
	blob, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil || len(blob) <= cfSaltSize+cfNonceSize {
		return "", errCloudflareDecrypt
	}
	salt := blob[:cfSaltSize]
	nonce := blob[cfSaltSize : cfSaltSize+cfNonceSize]
	ciphertext := blob[cfSaltSize+cfNonceSize:]
	key, err := deriveCloudflareKey(masterKey, salt)
	if err != nil {
		return "", errCloudflareDecrypt
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", errCloudflareDecrypt
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", errCloudflareDecrypt
	}
	aad := []byte("cf-token:" + encVersion + ":" + accountID)
	plain, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil || len(plain) == 0 {
		return "", errCloudflareDecrypt
	}
	return string(plain), nil
}
