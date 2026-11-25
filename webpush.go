package webpush

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unsafe"
)

const (
	// MaxRecordSize is the maximum record size per RFC 8188.
	MaxRecordSize uint32 = 4096
	// MinRecordSize is the minimum record size per RFC 8291 (86 bytes header + 16 bytes auth tag + 1 byte delimiter).
	MinRecordSize uint32 = 103
)

var (
	ErrMaxPadExceeded = errors.New("payload has exceeded the maximum length")
	ErrNilSubscription = errors.New("subscription cannot be nil")
	ErrInvalidRecordSize = errors.New("record size is smaller than minimum required")
)

// saltFunc generates a salt of 16 bytes
var saltFunc = func() ([]byte, error) {
	salt := make([]byte, 16)
	_, err := rand.Read(salt)
	if err != nil {
		return salt, err
	}

	return salt, nil
}

// HTTPClient is an interface for sending the notification HTTP request / testing
type HTTPClient interface {
	Do(*http.Request) (*http.Response, error)
}

// Options are config and extra params needed to send a notification
type Options struct {
	AuthScheme      AuthScheme // VAPID authentication scheme, defaults to "vapid"
	HTTPClient      HTTPClient // Will replace with *http.Client by default if not included
	RecordSize      uint32     // Limit the record size
	Subscriber      string     // Sub in VAPID JWT token
	Topic           string     // Set the Topic header to collapse a pending messages (Optional)
	TTL             int        // Set the TTL on the endpoint POST request
	Urgency         Urgency    // Set the Urgency header to change a message priority (Optional)
	VAPIDPublicKey  string     // VAPID public key, passed in VAPID Authorization header
	VAPIDPrivateKey string     // VAPID private key, used to sign VAPID JWT token
	VapidExpiration time.Time  // optional expiration for VAPID JWT token (defaults to now + 12 hours)
}

// Keys are the base64 encoded values from PushSubscription.getKey()
type Keys struct {
	Auth   string `json:"auth"`
	P256dh string `json:"p256dh"`
}

// Subscription represents a PushSubscription object from the Push API
type Subscription struct {
	Endpoint string `json:"endpoint"`
	Keys     Keys   `json:"keys"`
}

// SendNotification calls SendNotificationWithContext with default context for backwards-compatibility
func SendNotification(message []byte, s *Subscription, options *Options) (*http.Response, error) {
	return SendNotificationWithContext(context.Background(), message, s, options)
}

// SendNotificationWithContext sends a push notification to a subscription's endpoint
// Message Encryption for Web Push, and VAPID protocols.
// FOR MORE INFORMATION SEE RFC8291: https://datatracker.ietf.org/doc/rfc8291
func SendNotificationWithContext(ctx context.Context, message []byte, s *Subscription, options *Options) (*http.Response, error) {
	if s == nil {
		return nil, ErrNilSubscription
	}
	if options == nil {
		options = &Options{}
	}

	// Authentication secret (auth_secret)
	authSecret, err := decodeSubscriptionKey(s.Keys.Auth)
	if err != nil {
		return nil, err
	}

	// dh (Diffie Hellman)
	dh, err := decodeSubscriptionKey(s.Keys.P256dh)
	if err != nil {
		return nil, err
	}

	// Generate 16 byte salt
	salt, err := saltFunc()
	if err != nil {
		return nil, err
	}

	// Create the ecdh_secret shared key pair
	curve := ecdh.P256()

	// Application server key pairs (single use)
	localPrivateKey, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	localPublicKey := localPrivateKey.PublicKey().Bytes()

	// Combine application keys with receiver's EC public key
	remotePublicKey, err := curve.NewPublicKey(dh)
	if err != nil {
		return nil, errors.New("unmarshal error: public key is not a valid point on the curve")
	}

	// Derive ECDH shared secret
	sharedECDHSecret, err := localPrivateKey.ECDH(remotePublicKey)
	if err != nil {
		return nil, errors.New("encryption error: ECDH shared secret isn't on curve")
	}

	hash := sha256.New

	// ikm
	const webPushInfoPrefix = "WebPush: info\x00"
	prkInfoLen := len(webPushInfoPrefix) + len(dh) + len(localPublicKey)
	var prkInfoBuf [144]byte
	var prkInfo string
	if prkInfoLen <= len(prkInfoBuf) {
		n := copy(prkInfoBuf[:], webPushInfoPrefix)
		n += copy(prkInfoBuf[n:], dh)
		n += copy(prkInfoBuf[n:], localPublicKey)
		prkInfo = unsafe.String(&prkInfoBuf[0], n)
	} else {
		buf := make([]byte, 0, prkInfoLen)
		buf = append(buf, webPushInfoPrefix...)
		buf = append(buf, dh...)
		buf = append(buf, localPublicKey...)
		prkInfo = unsafe.String(&buf[0], len(buf))
	}

	ikm, err := hkdf.Key(hash, sharedECDHSecret, authSecret, prkInfo, 32)
	if err != nil {
		return nil, err
	}

	// Derive Content Encryption Key and Nonce from a single PRK extraction
	prk, err := hkdf.Extract(hash, ikm, salt)
	if err != nil {
		return nil, err
	}

	contentEncryptionKey, err := hkdf.Expand(hash, prk, "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		return nil, err
	}

	nonce, err := hkdf.Expand(hash, prk, "Content-Encoding: nonce\x00", 12)
	if err != nil {
		return nil, err
	}

	// Cipher
	c, err := aes.NewCipher(contentEncryptionKey)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(c)
	if err != nil {
		return nil, err
	}

	// Get the record size
	recordSize := options.RecordSize
	if recordSize == 0 {
		recordSize = MaxRecordSize
	} else if recordSize < MinRecordSize {
		return nil, ErrInvalidRecordSize
	}

	recordLength := int(recordSize) - 16
	headerLen := len(salt) + 4 + 1 + len(localPublicKey)
	maxPayloadLen := recordLength - headerLen
	if len(message)+1 > maxPayloadLen {
		return nil, ErrMaxPadExceeded
	}

	// Allocate a single buffer for header + padded plaintext + GCM tag
	record := make([]byte, headerLen+maxPayloadLen, int(recordSize))

	// Encryption Content-Coding Header
	n := copy(record, salt)
	binary.BigEndian.PutUint32(record[n:], recordSize)
	n += 4
	record[n] = byte(len(localPublicKey))
	n++
	copy(record[n:], localPublicKey)

	// Copy message and set padding ending delimiter (remaining bytes are already zero)
	copy(record[headerLen:], message)
	record[headerLen+len(message)] = 0x02

	// Compose the ciphertext in place
	record = gcm.Seal(record[:headerLen], nonce, record[headerLen:], nil)

	// POST request
	if ctx == nil {
		ctx = context.Background()
	}

	req, err := http.NewRequestWithContext(ctx, "POST", s.Endpoint, bytes.NewReader(record))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Encoding", "aes128gcm")
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("TTL", strconv.Itoa(options.TTL))

	// Сheck the optional headers
	if len(options.Topic) > 0 {
		req.Header.Set("Topic", options.Topic)
	}

	if isValidUrgency(options.Urgency) {
		req.Header.Set("Urgency", string(options.Urgency))
	}

	expiration := options.VapidExpiration
	if expiration.IsZero() {
		expiration = time.Now().Add(time.Hour * 12)
	}

	// Get VAPID headers
	vapidHeaders, err := generateVAPIDHeaders(
		s.Endpoint,
		options.Subscriber,
		options.VAPIDPublicKey,
		options.VAPIDPrivateKey,
		expiration,
		options.AuthScheme,
	)
	if err != nil {
		return nil, err
	}

	for key, value := range vapidHeaders {
		req.Header.Set(key, value)
	}

	// Send the request
	client := options.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}

	return client.Do(req)
}

// decodeSubscriptionKey decodes a base64 subscription key.
func decodeSubscriptionKey(key string) ([]byte, error) {
	key = strings.TrimRight(key, "=")
	if strings.ContainsAny(key, "+/") {
		return base64.RawStdEncoding.DecodeString(key)
	}

	bytes, err := base64.RawURLEncoding.DecodeString(key)
	if err == nil {
		return bytes, nil
	}

	return base64.RawStdEncoding.DecodeString(key)
}
