package webpush

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// AuthScheme is the type for VAPID authentication schemes.
type AuthScheme string

const (
	// Vapid is the original VAPID scheme.
	Vapid AuthScheme = "vapid"
	// WebPush is the modern VAPID scheme.
	WebPush AuthScheme = "webpush"
)

// GenerateVAPIDKeys will create a private and public VAPID key pair
func GenerateVAPIDKeys() (privateKey, publicKey string, err error) {
	// Get the private key from the P256 curve
	private, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return
	}

	public := private.PublicKey().Bytes()

	// Convert to base64
	publicKey = base64.RawURLEncoding.EncodeToString(public)
	privateKey = base64.RawURLEncoding.EncodeToString(private.Bytes())

	return
}

// Generates the ECDSA private key for the JWT encryption
func generateVAPIDHeaderKeys(privateKey []byte) (*ecdsa.PrivateKey, error) {
	return ecdsa.ParseRawPrivateKey(elliptic.P256(), privateKey)
}

// generateVAPIDHeaders generates the VAPID headers.
// It returns a map of headers.
func generateVAPIDHeaders(
	endpoint,
	subscriber,
	vapidPublicKey,
	vapidPrivateKey string,
	expiration time.Time,
	authScheme AuthScheme,
) (map[string]string, error) {
	// Create the JWT token
	subURL, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	if subURL.Scheme == "" || subURL.Host == "" {
		return nil, errors.New("endpoint must be a valid absolute URL")
	}

	// Unless subscriber is an HTTPS URL or already has a mailto scheme, assume an e-mail address
	if !strings.HasPrefix(subscriber, "https:") && !strings.HasPrefix(subscriber, "mailto:") {
		subscriber = "mailto:" + subscriber
	}

	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"aud": subURL.Scheme + "://" + subURL.Host,
		"exp": expiration.Unix(),
		"sub": subscriber,
	})

	// Decode the VAPID private key
	decodedVapidPrivateKey, err := decodeVapidKey(vapidPrivateKey)
	if err != nil {
		return nil, err
	}

	privKey, err := generateVAPIDHeaderKeys(decodedVapidPrivateKey)
	if err != nil {
		return nil, err
	}

	// Sign token with private key
	jwtString, err := token.SignedString(privKey)
	if err != nil {
		return nil, err
	}

	headers := make(map[string]string, 2)

	switch authScheme {
	case WebPush:
		headers["Authorization"] = "WebPush " + jwtString
		headers["Crypto-Key"] = "p256ecdsa=" + vapidPublicKey
	default: // Default to the old scheme
		pubKey, err := decodeVapidKey(vapidPublicKey)
		if err != nil {
			return nil, err
		}
		headers["Authorization"] = "vapid t=" + jwtString + ", k=" + base64.RawURLEncoding.EncodeToString(pubKey)
	}

	return headers, nil
}

// Need to decode the vapid private key in multiple base64 formats
// Solution from: https://github.com/SherClockHolmes/webpush-go/issues/29
func decodeVapidKey(key string) ([]byte, error) {
	if strings.Contains(key, "=") {
		return base64.URLEncoding.DecodeString(key)
	}

	return base64.RawURLEncoding.DecodeString(key)
}
