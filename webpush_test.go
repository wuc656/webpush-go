package webpush

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type testHTTPClient struct{}

func (*testHTTPClient) Do(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 201}, nil
}

func getURLEncodedTestSubscription() *Subscription {
	return &Subscription{
		Endpoint: "https://updates.push.services.mozilla.com/wpush/v2/gAAAAA",
		Keys: Keys{
			P256dh: "BNNL5ZaTfK81qhXOx23-wewhigUeFb632jN6LvRWCFH1ubQr77FE_9qV1FuojuRmHP42zmf34rXgW80OvUVDgTk",
			Auth:   "zqbxT6JKstKSY9JKibZLSQ",
		},
	}
}

func getStandardEncodedTestSubscription() *Subscription {
	return &Subscription{
		Endpoint: "https://updates.push.services.mozilla.com/wpush/v2/gAAAAA",
		Keys: Keys{
			P256dh: "BNNL5ZaTfK81qhXOx23+wewhigUeFb632jN6LvRWCFH1ubQr77FE/9qV1FuojuRmHP42zmf34rXgW80OvUVDgTk=",
			Auth:   "zqbxT6JKstKSY9JKibZLSQ==",
		},
	}
}

func TestSendNotificationToURLEncodedSubscription(t *testing.T) {
	vapidPrivateKey, vapidPublicKey, err := GenerateVAPIDKeys()
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		authScheme AuthScheme
	}{
		{Vapid},
		{WebPush},
	}

	for _, test := range tests {
		resp, err := SendNotification([]byte("Test"), getURLEncodedTestSubscription(), &Options{
			HTTPClient:      &testHTTPClient{},
			RecordSize:      3070,
			Subscriber:      "<EMAIL@EXAMPLE.COM>",
			Topic:           "test_topic",
			TTL:             0,
			Urgency:         "low",
			VAPIDPublicKey:  vapidPublicKey,
			VAPIDPrivateKey: vapidPrivateKey,
			AuthScheme:      test.authScheme,
		})
		if err != nil {
			t.Fatal(err)
		}

		if resp.StatusCode != 201 {
			t.Fatalf(
				"Incorrect status code, expected=%d, got=%d",
				201,
				resp.StatusCode,
			)
		}
	}
}

func TestSendNotificationToStandardEncodedSubscription(t *testing.T) {
	vapidPrivateKey, vapidPublicKey, err := GenerateVAPIDKeys()
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		authScheme AuthScheme
	}{
		{Vapid},
		{WebPush},
	}

	for _, test := range tests {
		resp, err := SendNotification([]byte("Test"), getStandardEncodedTestSubscription(), &Options{
			HTTPClient:      &testHTTPClient{},
			Subscriber:      "<EMAIL@EXAMPLE.COM>",
			Topic:           "test_topic",
			TTL:             0,
			Urgency:         "low",
			VAPIDPublicKey:  vapidPublicKey,
			VAPIDPrivateKey: vapidPrivateKey,
			AuthScheme:      test.authScheme,
		})
		if err != nil {
			t.Fatal(err)
		}

		if resp.StatusCode != 201 {
			t.Fatalf(
				"Incorrect status code, expected=%d, got=%d",
				201,
				resp.StatusCode,
			)
		}
	}
}

func TestSendTooLargeNotification(t *testing.T) {
	tests := []struct {
		authScheme AuthScheme
	}{
		{Vapid},
		{WebPush},
	}

	for _, test := range tests {
		_, err := SendNotification([]byte(strings.Repeat("Test", int(MaxRecordSize))), getStandardEncodedTestSubscription(), &Options{
			HTTPClient:      &testHTTPClient{},
			Subscriber:      "<EMAIL@EXAMPLE.COM>",
			Topic:           "test_topic",
			TTL:             0,
			Urgency:         "low",
			VAPIDPublicKey:  "test-public",
			VAPIDPrivateKey: "testKey",
			AuthScheme:      test.authScheme,
		})
		if !errors.Is(err, ErrMaxPadExceeded) {
			t.Fatalf("expected=%v, got=%v", ErrMaxPadExceeded, err)
		}
	}
}

type capturingHTTPClient struct {
	req  *http.Request
	body []byte
}

func (c *capturingHTTPClient) Do(req *http.Request) (*http.Response, error) {
	c.req = req
	if req.Body != nil {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		c.body = body
	}
	return &http.Response{StatusCode: 201, Body: io.NopCloser(bytes.NewReader(nil))}, nil
}

func TestSendNotificationDecryptionRoundTrip(t *testing.T) {
	receiverPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authSecret := make([]byte, 16)
	if _, err := rand.Read(authSecret); err != nil {
		t.Fatal(err)
	}

	vapidPrivateKey, vapidPublicKey, err := GenerateVAPIDKeys()
	if err != nil {
		t.Fatal(err)
	}

	sub := &Subscription{
		Endpoint: "https://updates.push.services.mozilla.com/wpush/v2/gAAAAA",
		Keys: Keys{
			P256dh: base64.RawURLEncoding.EncodeToString(receiverPriv.PublicKey().Bytes()),
			Auth:   base64.RawURLEncoding.EncodeToString(authSecret),
		},
	}

	client := &capturingHTTPClient{}
	want := []byte("Hello, RFC 8291 WebPush!")
	resp, err := SendNotification(want, sub, &Options{
		HTTPClient:      client,
		Subscriber:      "test@example.com",
		VAPIDPublicKey:  vapidPublicKey,
		VAPIDPrivateKey: vapidPrivateKey,
		TTL:             30,
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 201 {
		t.Fatalf("expected status 201, got %d", resp.StatusCode)
	}

	body := client.body
	if len(body) < 21 {
		t.Fatalf("encrypted body too short: %d", len(body))
	}

	salt := body[:16]
	rs := binary.BigEndian.Uint32(body[16:20])
	if rs != MaxRecordSize {
		t.Fatalf("expected record size %d, got %d", MaxRecordSize, rs)
	}
	idLen := int(body[20])
	if idLen != 65 || len(body) < 21+idLen {
		t.Fatalf("invalid sender public key length: %d", idLen)
	}
	senderPubBytes := body[21 : 21+idLen]
	ciphertext := body[21+idLen:]

	senderPub, err := ecdh.P256().NewPublicKey(senderPubBytes)
	if err != nil {
		t.Fatal(err)
	}
	sharedSecret, err := receiverPriv.ECDH(senderPub)
	if err != nil {
		t.Fatal(err)
	}

	prkInfo := append([]byte("WebPush: info\x00"), receiverPriv.PublicKey().Bytes()...)
	prkInfo = append(prkInfo, senderPubBytes...)
	ikm, err := hkdf.Key(sha256.New, sharedSecret, authSecret, string(prkInfo), 32)
	if err != nil {
		t.Fatal(err)
	}

	cek, err := hkdf.Key(sha256.New, ikm, salt, "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := hkdf.Key(sha256.New, ikm, salt, "Content-Encoding: nonce\x00", 12)
	if err != nil {
		t.Fatal(err)
	}

	block, err := aes.NewCipher(cek)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		t.Fatalf("decryption failed: %v", err)
	}

	trimmed := bytes.TrimRight(plaintext, "\x00")
	if len(trimmed) == 0 || trimmed[len(trimmed)-1] != 0x02 {
		t.Fatalf("missing 0x02 padding delimiter")
	}
	got := trimmed[:len(trimmed)-1]
	if !bytes.Equal(got, want) {
		t.Fatalf("decrypted payload mismatch: got %q, want %q", got, want)
	}
}

func TestSendNotificationEdgeCases(t *testing.T) {
	if _, err := SendNotification([]byte("Test"), nil, &Options{}); !errors.Is(err, ErrNilSubscription) {
		t.Fatalf("expected %v, got %v", ErrNilSubscription, err)
	}

	if _, err := SendNotification([]byte("Test"), getURLEncodedTestSubscription(), &Options{
		HTTPClient: &testHTTPClient{},
		RecordSize: MinRecordSize - 1,
	}); !errors.Is(err, ErrInvalidRecordSize) {
		t.Fatalf("expected %v, got %v", ErrInvalidRecordSize, err)
	}
}
