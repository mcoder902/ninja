package rdp

import (
	"bytes"
	"encoding/asn1"
	"testing"
)

// داده‌های کنسرو برای بنچمارک — یکبار ساخته می‌شوند تا خودِ ساختشان شمرده نشود
var benchChallenge *NTLMChallenge

func init() {
	// 32 هدر + TargetName(8) + AVpairs، معتبر — از تست رگرسیون
	data := make([]byte, 56)
	copy(data[0:8], "NTLMSSP\x00")
	data[8] = 2
	data[12] = 8
	data[16] = 32
	copy(data[32:40], []byte("S\x00E\x00R\x00V\x00"))
	data[40] = 8
	data[44] = 48
	copy(data[48:56], []byte{1, 0, 4, 0, 'a', 'b', 'c', 'd'})
	ch, err := ParseNTLMChallenge(data)
	if err != nil {
		panic(err)
	}
	benchChallenge = ch
}

var benchConnConfirm = func() []byte {
	x224 := make([]byte, 15)
	x224[0] = 14   // length indicator (body = x224[1:15])
	x224[1] = 0xD0 // CC TPDU
	// body[6:] = negotiation block = x224[7:15]
	x224[7] = 0x02 // typeNegotiationResponse
	x224[8] = 0x00 // flags
	x224[9] = 8    // len LE = 8
	x224[10] = 0x00
	x224[11] = 0x02 // selected = ProtoHybrid (LE uint32)
	x224[12] = 0
	x224[13] = 0
	x224[14] = 0
	return x224
}()

var benchTSRequest = func() []byte {
	type benchNego struct {
		Token []byte `asn1:"explicit,tag:0"`
	}
	type benchReq struct {
		Version    int         `asn1:"explicit,tag:0"`
		NegoTokens []benchNego `asn1:"explicit,optional,tag:1"`
	}
	t2 := make([]byte, 64)
	copy(t2[0:8], "NTLMSSP\x00")
	t2[8] = 2
	der, err := asn1.Marshal(benchReq{
		Version:    6,
		NegoTokens: []benchNego{{Token: t2}},
	})
	if err != nil {
		panic(err)
	}
	return der
}()

func BenchmarkParseNTLMChallenge(b *testing.B) {
	data := make([]byte, 56)
	copy(data[0:8], "NTLMSSP\x00")
	data[8] = 2
	data[12] = 8
	data[16] = 32
	copy(data[32:40], []byte("S\x00E\x00R\x00V\x00"))
	data[40] = 8
	data[44] = 48
	copy(data[48:56], []byte{1, 0, 4, 0, 'a', 'b', 'c', 'd'})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ParseNTLMChallenge(data); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseConnectionConfirm(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ParseConnectionConfirm(benchConnConfirm); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkReadTSRequest(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r := bytes.NewReader(benchTSRequest)
		if _, err := readTSRequest(r); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGenerateNTLMAuthenticate(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, err := GenerateNTLMAuthenticate([]byte("type1mock"), "DOM", "user", "pass", benchChallenge)
		if err != nil {
			b.Fatal(err)
		}
	}
}
