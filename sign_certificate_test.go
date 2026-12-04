package cryptobrokerclientgo

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"reflect"
	"testing"
	"time"

	protobuf "github.com/open-crypto-broker/crypto-broker-client-go/internal/gen/cryptobroker/v1"
	"github.com/stretchr/testify/mock"
	"google.golang.org/grpc"
)

func TestLibrary_SignCertificateMLDSA(t *testing.T) {
	for _, variant := range []struct {
		name       string
		parameters mldsa.Parameters
	}{
		{"MLDSA44-Cert", mldsa.MLDSA44()},
		{"MLDSA65-Cert", mldsa.MLDSA65()},
		{"MLDSA87-Cert", mldsa.MLDSA87()},
	} {
		t.Run(variant.name, func(t *testing.T) {
			privateKey, err := mldsa.GenerateKey(variant.parameters)
			if err != nil {
				t.Fatal(err)
			}

			privateDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
			if err != nil {
				t.Fatal(err)
			}

			for _, key := range []struct {
				name  string
				bytes []byte
			}{
				{"DER", privateDER},
				{"PEM", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})},
			} {
				for _, format := range []OutputFormatSign{OutputFormatDer, OutputFormatPem} {
					t.Run(key.name+"/"+protobuf.SignOutputFormat(format).String(), func(t *testing.T) {
						client := &mockedGRPCClient{}
						expected := &protobuf.SignCertificateResponse{Descriptor_: &protobuf.CryptoDescriptor{Profile: variant.name, Operation: "SignCertificate"}}
						client.On("SignCertificate", mock.Anything, mock.MatchedBy(func(req *protobuf.SignCertificateRequest) bool {
							return req.GetProfile() == variant.name && req.GetCsr() == "CSR PEM" && req.GetCaCert() == "CA PEM" &&
								bytes.Equal(req.GetKeySource().GetSingle().GetRawKey(), privateDER) && OutputFormatSign(req.GetOutputFormat()) == format
						})).Return(expected, nil).Once()
						response, callErr := (&Library{client: client}).SignCertificate(context.Background(), SignCertificatePayload{
							Profile: variant.name, CSR: []byte("CSR PEM"), CACert: []byte("CA PEM"),
							KeySource: SignKeySource{Single: &KeySource{RawKey: key.bytes}}, OutputFormat: format,
						})
						if callErr != nil || response != expected {
							t.Fatalf("SignCertificate() response=%v, err=%v", response, callErr)
						}
						client.AssertExpectations(t)
					})
				}
			}
		})
	}
}

func TestLibrary_SignCertificate(t *testing.T) {
	mockedClient := &mockedGRPCClient{}
	privateDER, _ := testSigningKeyMaterial(t)
	zeroTime := time.Time{}
	currentTime := time.Now()

	type mockFunc func()
	type fields struct {
		client protobuf.CryptoServiceClient
		conn   *grpc.ClientConn
	}
	type args struct {
		ctx     context.Context
		payload SignCertificatePayload
	}
	tests := []struct {
		name     string
		fields   fields
		mockFunc mockFunc
		args     args
		want     *protobuf.SignCertificateResponse
		wantErr  bool
	}{
		{
			name: "SignCertificate() succeeds when client returns response without error and PEM encoding is used",
			fields: fields{
				client: mockedClient,
				conn:   &grpc.ClientConn{},
			},
			mockFunc: func() {
				resp := &protobuf.SignCertificateResponse{
					SignedCertificate: &protobuf.SignCertificateResponse_Pem{Pem: "-----BEGIN CERTIFICATE-----\nMIICaDCCAe6gAwIBAgIUHereBfzbYtrts/fQz5amVRJeNkwwCgYIKoZIzj0EAwQw\ngYYxCzAJBgNVBAYTAkRFMRAwDgYDVQQIDAdCYXZhcmlhMRowGAYDVQQKDBFUZXN0\nLU9yZ2FuaXphdGlvbjEdMBsGA1UECwwUVGVzdC1Pcmdhbml6YXRpb24tQ0ExKjAo\nBgNVBAMMIVRlc3QtT3JnYW5pemF0aW9uLUludGVybWVkaWF0ZS1DQTAeFw0yNTA5\nMTYxMTM1NTFaFw0yNjA5MTYxMjM1NTFaMEwxCzAJBgNVBAYTAkRFMQswCQYDVQQI\nEwJCQTEMMAoGA1UEChMDU0FQMQ8wDQYDVQQDEwZNeUNlcnQxETAPBgNVBAUTCDAx\nMjM0NTU2MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEgLWqYJmgsXLUJLta6oIOykuz\nGNz76VMZj+wcfb9+MZA5A/WSfPVk9/JigQOfF49JcOI1Wb+gIfq1TNAkK/xOMTjf\npxXeYglrFW/e278Q3TbYvhEHI3kOgIUJDbhSvRn/o1YwVDAOBgNVHQ8BAf8EBAMC\nBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwIwDAYDVR0TAQH/BAIwADAfBgNVHSMEGDAW\ngBT3KuJBMgQEcYrmI1TyGOb0P2/P3zAKBggqhkjOPQQDBANoADBlAjEAysok6BwR\nmNOrt4UeBpw2NF87xuoek/dF9lXOalpXtp+cXHjgigcWmguT48ve29CmAjBNir0W\ns4SQBr9PwtCbILoLwMihfkqIjjib63+q30YpW6nghOlKv2iI1Yobd05HBH8=\n-----END CERTIFICATE-----\n"},
				}
				mockedClient.On("SignCertificate", mock.Anything, mock.Anything).
					Return(resp, nil).Once()
			},
			args: args{
				ctx: context.TODO(),
				payload: SignCertificatePayload{
					OutputFormat: OutputFormatPem,
					KeySource:    SignKeySource{Single: &KeySource{RawKey: privateDER}},
					CACert:       []byte("CA certificate"),
				},
			},
			want: &protobuf.SignCertificateResponse{
				SignedCertificate: &protobuf.SignCertificateResponse_Pem{Pem: "-----BEGIN CERTIFICATE-----\nMIICaDCCAe6gAwIBAgIUHereBfzbYtrts/fQz5amVRJeNkwwCgYIKoZIzj0EAwQw\ngYYxCzAJBgNVBAYTAkRFMRAwDgYDVQQIDAdCYXZhcmlhMRowGAYDVQQKDBFUZXN0\nLU9yZ2FuaXphdGlvbjEdMBsGA1UECwwUVGVzdC1Pcmdhbml6YXRpb24tQ0ExKjAo\nBgNVBAMMIVRlc3QtT3JnYW5pemF0aW9uLUludGVybWVkaWF0ZS1DQTAeFw0yNTA5\nMTYxMTM1NTFaFw0yNjA5MTYxMjM1NTFaMEwxCzAJBgNVBAYTAkRFMQswCQYDVQQI\nEwJCQTEMMAoGA1UEChMDU0FQMQ8wDQYDVQQDEwZNeUNlcnQxETAPBgNVBAUTCDAx\nMjM0NTU2MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEgLWqYJmgsXLUJLta6oIOykuz\nGNz76VMZj+wcfb9+MZA5A/WSfPVk9/JigQOfF49JcOI1Wb+gIfq1TNAkK/xOMTjf\npxXeYglrFW/e278Q3TbYvhEHI3kOgIUJDbhSvRn/o1YwVDAOBgNVHQ8BAf8EBAMC\nBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwIwDAYDVR0TAQH/BAIwADAfBgNVHSMEGDAW\ngBT3KuJBMgQEcYrmI1TyGOb0P2/P3zAKBggqhkjOPQQDBANoADBlAjEAysok6BwR\nmNOrt4UeBpw2NF87xuoek/dF9lXOalpXtp+cXHjgigcWmguT48ve29CmAjBNir0W\ns4SQBr9PwtCbILoLwMihfkqIjjib63+q30YpW6nghOlKv2iI1Yobd05HBH8=\n-----END CERTIFICATE-----\n"},
			},
			wantErr: false,
		},
		{
			name: "SignCertificate() succeeds when client returns response without error and DER encoding is used",
			fields: fields{
				client: mockedClient,
				conn:   &grpc.ClientConn{},
			},
			mockFunc: func() {
				resp := &protobuf.SignCertificateResponse{
					SignedCertificate: &protobuf.SignCertificateResponse_Der{Der: []byte{0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xc3, 0x50, 0x4b, 0x03, 0x04}},
				}
				mockedClient.On("SignCertificate", mock.Anything, mock.MatchedBy(func(request *protobuf.SignCertificateRequest) bool {
					return string(request.GetKeySource().GetSingle().GetRawKey()) == string(privateDER)
				})).
					Return(resp, nil).Once()
			},
			args: args{
				ctx: context.TODO(),
				payload: SignCertificatePayload{
					OutputFormat: OutputFormatDer,
					KeySource:    SignKeySource{Single: &KeySource{RawKey: privateDER}},
					CACert:       []byte("CA certificate"),
				},
			},
			want: &protobuf.SignCertificateResponse{
				SignedCertificate: &protobuf.SignCertificateResponse_Der{Der: []byte{0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xc3, 0x50, 0x4b, 0x03, 0x04}},
			},
			wantErr: false,
		},
		{
			name: "SignCertificate() fails when client returns non-nil error",
			fields: fields{
				client: mockedClient,
				conn:   &grpc.ClientConn{},
			},
			mockFunc: func() {
				mockedClient.On("SignCertificate", mock.Anything, mock.Anything).
					Return(&protobuf.SignCertificateResponse{}, errors.New("some error")).Once()
			},
			args: args{
				ctx:     context.TODO(),
				payload: SignCertificatePayload{OutputFormat: OutputFormatDer, KeySource: testCertificateSignKeySource(t), CACert: []byte("CA certificate")},
			},
			want:    nil,
			wantErr: true,
		},
		{
			name: "SignCertificate() fails when client asks for unsupported output format",
			fields: fields{
				client: mockedClient,
				conn:   &grpc.ClientConn{},
			},
			mockFunc: func() {},
			args: args{
				ctx: context.TODO(),
				payload: SignCertificatePayload{
					OutputFormat: OutputFormatSign(20),
					KeySource:    testCertificateSignKeySource(t),
					CACert:       []byte("CA certificate"),
				},
			},
			want:    nil,
			wantErr: true,
		},
		{
			name: "SignCertificate() fails when user provides invalid NotBefore timestamp",
			fields: fields{
				client: mockedClient,
				conn:   &grpc.ClientConn{},
			},
			mockFunc: func() {

			},
			args: args{
				ctx: context.TODO(),
				payload: SignCertificatePayload{
					ValidNotBefore: &zeroTime,
					ValidNotAfter:  &currentTime,
					OutputFormat:   OutputFormatPem,
					KeySource:      testCertificateSignKeySource(t),
					CACert:         []byte("CA certificate"),
				},
			},
			want:    nil,
			wantErr: true,
		},
		{
			name: "SignCertificate() fails when user provides invalid NotAfter timestamp",
			fields: fields{
				client: mockedClient,
				conn:   &grpc.ClientConn{},
			},
			mockFunc: func() {

			},
			args: args{
				ctx: context.TODO(),
				payload: SignCertificatePayload{
					ValidNotBefore: &currentTime,
					ValidNotAfter:  &zeroTime,
					OutputFormat:   OutputFormatPem,
					KeySource:      testCertificateSignKeySource(t),
					CACert:         []byte("CA certificate"),
				},
			},
			want:    nil,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lib := &Library{
				client: tt.fields.client,
				conn:   tt.fields.conn,
			}

			tt.mockFunc()

			got, err := lib.SignCertificate(tt.args.ctx, tt.args.payload)
			if (err != nil) != tt.wantErr {
				t.Errorf("Library.SignCertificate() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Library.SignCertificate() = %v, want %v", got, tt.want)
			}
			mockedClient.AssertExpectations(t)
		})
	}
}

func TestLibrary_SignCertificateUsesSignKeySource(t *testing.T) {
	privateDER, _ := testSigningKeyMaterial(t)
	tests := []struct {
		name      string
		keySource KeySource
		caCert    []byte
		matches   func(*protobuf.SignCertificateRequest) bool
	}{
		{
			name:      "DER key is preserved",
			keySource: KeySource{RawKey: privateDER},
			caCert:    []byte("CA certificate"),
			matches: func(req *protobuf.SignCertificateRequest) bool {
				return string(req.GetKeySource().GetSingle().GetRawKey()) == string(privateDER) &&
					req.GetCaCert() == "CA certificate"
			},
		},
		{
			name:      "KMS key ID",
			keySource: KeySource{KeyID: "ca-signing-key"},
			matches: func(req *protobuf.SignCertificateRequest) bool {
				return req.GetKeySource().GetSingle().GetKeyId() == "ca-signing-key" &&
					req.GetCaCert() == ""
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := &mockedGRPCClient{}
			client.On("SignCertificate", mock.Anything, mock.MatchedBy(test.matches)).
				Return(&protobuf.SignCertificateResponse{}, nil).Once()
			library := &Library{client: client, conn: &grpc.ClientConn{}}

			_, err := library.SignCertificate(context.Background(), SignCertificatePayload{
				KeySource:    SignKeySource{Single: &test.keySource},
				CACert:       test.caCert,
				OutputFormat: OutputFormatDer,
			})
			if err != nil {
				t.Fatalf("SignCertificate() error = %v", err)
			}
			client.AssertExpectations(t)
		})
	}
}

func TestLibrary_SignCertificateRejectsInvalidSigningMaterial(t *testing.T) {
	validKeySource := testCertificateSignKeySource(t)
	tests := []struct {
		name      string
		keySource SignKeySource
		caCert    []byte
	}{
		{
			name:      "raw key without CA certificate",
			keySource: validKeySource,
		},
		{
			name:      "KMS key ID with CA certificate",
			keySource: SignKeySource{Single: &KeySource{KeyID: "ca-signing-key"}},
			caCert:    []byte("CA certificate"),
		},
		{
			name: "component keys",
			keySource: SignKeySource{ComponentKeys: []KeySource{
				*validKeySource.Single,
			}},
			caCert: []byte("CA certificate"),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := (&Library{client: &mockedGRPCClient{}}).SignCertificate(context.Background(), SignCertificatePayload{
				KeySource:    test.keySource,
				CACert:       test.caCert,
				OutputFormat: OutputFormatDer,
			})
			if err == nil {
				t.Fatal("SignCertificate() error = nil, want validation error")
			}
		})
	}
}

func testCertificateSignKeySource(t *testing.T) SignKeySource {
	t.Helper()
	privateDER, _ := testSigningKeyMaterial(t)
	key := KeySource{RawKey: privateDER}
	return SignKeySource{Single: &key}
}
