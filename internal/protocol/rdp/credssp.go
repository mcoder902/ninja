package rdp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
)

const (
	StatusLogonFailure    uint32 = 0xC000006D
	StatusWrongPassword   uint32 = 0xC000006A
	StatusAccountLocked   uint32 = 0xC0000234
	StatusAccountDisabled uint32 = 0xC0000072
	StatusPasswordExpired uint32 = 0xC0000071
)

// ساختار مخصوص ارسال توسط کلاینت (بدون ErrorCode تا در ASN.1 تزریق نشود)
type tsRequestOut struct {
	Version     int        `asn1:"explicit,tag:0"`
	NegoTokens  []NegoData `asn1:"explicit,optional,tag:1"`
	AuthInfo    []byte     `asn1:"explicit,optional,tag:2"`
	PubKeyAuth  []byte     `asn1:"explicit,optional,tag:3"`
	ClientNonce []byte     `asn1:"explicit,optional,tag:5"`
}

// ساختار مخصوص دریافت از سرور
type tsRequestIn struct {
	Version     int        `asn1:"explicit,tag:0"`
	NegoTokens  []NegoData `asn1:"explicit,optional,tag:1"`
	AuthInfo    []byte     `asn1:"explicit,optional,tag:2"`
	PubKeyAuth  []byte     `asn1:"explicit,optional,tag:3"`
	ErrorCode   int        `asn1:"explicit,optional,tag:4"`
	ClientNonce []byte     `asn1:"explicit,optional,tag:5"`
}

type NegoData struct {
	NegoToken []byte `asn1:"explicit,tag:0"`
}

type AuthError struct {
	NTStatus uint32
	Message  string
}

func (e *AuthError) Error() string {
	return fmt.Sprintf("credssp: %s (NTSTATUS: 0x%08X)", e.Message, e.NTStatus)
}

func computePubKeyAuth(version int, serverPubKey, clientNonce []byte, sec *NTLMSessionSecurity) []byte {
	if len(serverPubKey) == 0 || sec == nil {
		return nil
	}
	if version >= 5 {
		h := sha256.New()
		h.Write([]byte("CredSSP Client-To-Server Binding Hash\x00"))
		h.Write(clientNonce)
		h.Write(serverPubKey)
		return sec.Seal(h.Sum(nil))
	}
	pubCopy := make([]byte, len(serverPubKey))
	copy(pubCopy, serverPubKey)
	return sec.Seal(pubCopy)
}

func isAuthDropError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "forcibly closed") ||
		strings.Contains(s, "connection reset") ||
		strings.Contains(s, "broken pipe")
}

func AuthenticateCredSSP(ctx context.Context, conn net.Conn, serverPubKey []byte, domain, user, password string, logFn ...func(string)) error {
	// ctx اینجا مستقیم برای I/O استفاده نمی‌شود (لغو اتصال توسط caller با
	// context.AfterFunc انجام می‌شود که conn را می‌بندد)؛ این گارد فقط
	// لغوِ قبلی را سریع تشخیص می‌دهد.
	if err := ctx.Err(); err != nil {
		return err
	}

	logStep := func(msg string) {}
	if len(logFn) > 0 && logFn[0] != nil {
		logStep = logFn[0]
	}

	logStep("CredSSP Step 1: Sending NTLM Negotiate (Type 1)")
	type1 := GenerateNTLMNegotiate()
	req1 := tsRequestOut{
		Version: 6,
		NegoTokens: []NegoData{
			{NegoToken: type1},
		},
	}
	if err := writeTSRequest(conn, req1); err != nil {
		return err
	}

	logStep("CredSSP Step 2: Reading Server Challenge (Type 2)")
	resp1, err := readTSRequest(conn)
	if err != nil {
		return err
	}
	if resp1.ErrorCode != 0 {
		return mapNTStatus(uint32(resp1.ErrorCode))
	}
	if len(resp1.NegoTokens) == 0 {
		return fmt.Errorf("credssp: empty nego tokens in challenge response")
	}

	ch, err := ParseNTLMChallenge(resp1.NegoTokens[0].NegoToken)
	if err != nil {
		return err
	}
	logStep(fmt.Sprintf("CredSSP Step 3: Challenge parsed (Target=%s, Ver=%d)", ch.TargetName, resp1.Version))

	type3, sec, err := GenerateNTLMAuthenticate(type1, domain, user, password, ch)
	if err != nil {
		return err
	}

	version := resp1.Version
	if version == 0 {
		version = 2
	}

	var clientNonce []byte
	if version >= 5 {
		clientNonce = make([]byte, 32)
		_, _ = rand.Read(clientNonce)
	}

	pubKeyAuth := computePubKeyAuth(version, serverPubKey, clientNonce, sec)

	logStep("CredSSP Step 4: Sending NTLM Authenticate (Type 3) + PubKeyAuth")
	req2 := tsRequestOut{
		Version: version,
		NegoTokens: []NegoData{
			{NegoToken: type3},
		},
		PubKeyAuth:  pubKeyAuth,
		ClientNonce: clientNonce,
	}
	if err := writeTSRequest(conn, req2); err != nil {
		if isAuthDropError(err) {
			return &AuthError{NTStatus: StatusLogonFailure, Message: "authentication rejected by server"}
		}
		return err
	}

	logStep("CredSSP Step 5: Reading Server Verification Response")
	resp2, err := readTSRequest(conn)
	if err != nil {
		if isAuthDropError(err) {
			return &AuthError{NTStatus: StatusLogonFailure, Message: "authentication rejected by server"}
		}
		return err
	}
	if resp2.ErrorCode != 0 {
		return mapNTStatus(uint32(resp2.ErrorCode))
	}

	logStep("CredSSP Step 6: Authentication Confirmed!")
	return nil
}

func mapNTStatus(code uint32) error {
	switch code {
	case StatusLogonFailure, StatusWrongPassword, 0x8009030C:
		return &AuthError{NTStatus: StatusLogonFailure, Message: "invalid credentials"}
	case StatusAccountLocked:
		return &AuthError{NTStatus: code, Message: "account is locked"}
	case StatusAccountDisabled:
		return &AuthError{NTStatus: code, Message: "account is disabled"}
	case StatusPasswordExpired:
		return &AuthError{NTStatus: code, Message: "password expired"}
	default:
		return &AuthError{NTStatus: code, Message: "authentication failed"}
	}
}

func writeTSRequest(w io.Writer, req tsRequestOut) error {
	data, err := asn1.Marshal(req)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

// maxTSRequestLength سقف امن طول پیام TSRequest؛ هم‌راستا با سقف TPKT
// در pdu.go تا یک سرور مخرب نتواند تخصیص حافظه‌ی نامحدود تحمیل کند.
const maxTSRequestLength = 65535

// GOP-PATCH (2026-12-05): بافر بدنه‌ی TSRequest از استخر می‌آید — هر تلاش
// CredSSP قبلاً دو تخصیصِ بدنه+چسباندنِ هدر داشت؛ حالا هدر داخل خودِ بافرِ
// استخری خوانده می‌شود و بعد از Unmarshal (که کپی مستقل می‌سازد) پس داده
// می‌شود. GC per-attempt به‌شدت کم می‌شود.
var tsRequestBodyPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, maxTSRequestLength)
		return &b
	},
}

func readTSRequest(r io.Reader) (*tsRequestIn, error) {
	var tag [2]byte
	if _, err := io.ReadFull(r, tag[:]); err != nil {
		return nil, err
	}
	if tag[0] != 0x30 {
		return nil, fmt.Errorf("credssp: expected ASN.1 sequence (0x30), got 0x%02X", tag[0])
	}
	var length int
	headerLen := 2
	if tag[1] < 0x80 {
		length = int(tag[1])
	} else {
		numBytes := int(tag[1] & 0x7f)
		if numBytes > 4 {
			return nil, fmt.Errorf("credssp: invalid ASN.1 length")
		}
		headerLen += numBytes
	}

	// سقف امن: مانع تخصیص حافظه‌ی عظیم در برابر طول غیرواقعی از سرور مخرب
	if length > maxTSRequestLength {
		return nil, fmt.Errorf("credssp: implausible TSRequest length %d", length)
	}

	pbufp := tsRequestBodyPool.Get().(*[]byte)
	buf := (*pbufp)[:headerLen+length]
	buf[0], buf[1] = tag[0], tag[1]
	if headerLen > 2 {
		if _, err := io.ReadFull(r, buf[2:headerLen]); err != nil {
			tsRequestBodyPool.Put(pbufp)
			return nil, err
		}
		for i := 2; i < headerLen; i++ {
			length = (length << 8) | int(buf[i])
		}
		if length > maxTSRequestLength { // طول واقعی بعد از خواندن چندبایتی
			tsRequestBodyPool.Put(pbufp)
			return nil, fmt.Errorf("credssp: implausible TSRequest length %d", length)
		}
	}
	if _, err := io.ReadFull(r, buf[headerLen:headerLen+length]); err != nil {
		tsRequestBodyPool.Put(pbufp)
		return nil, err
	}

	var req tsRequestIn
	// asn1.Unmarshal مقدارهای فیلدها را کپی می‌کند؛ پس دادن بافر به استخر امن است
	if _, err := asn1.Unmarshal(buf, &req); err != nil {
		tsRequestBodyPool.Put(pbufp)
		return nil, err
	}
	tsRequestBodyPool.Put(pbufp)
	return &req, nil
}
