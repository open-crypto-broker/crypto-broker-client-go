package cryptobrokerclientgo

import (
	"context"
	"errors"
	"reflect"
	"testing"

	protobuf "github.com/open-crypto-broker/crypto-broker-client-go/internal/gen/cryptobroker/v1"
	"github.com/stretchr/testify/mock"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

func TestLibrary_HashData(t *testing.T) {
	mockedClient := &mockedGRPCClient{}

	rawDigest := []byte{
		0x36, 0x91, 0x83, 0xd3, 0x78, 0x67, 0x73, 0xce, 0xf4, 0xe5, 0x6c, 0x7b, 0x84, 0x9e, 0x7e, 0xf5,
		0xf7, 0x42, 0x86, 0x75, 0x10, 0xb6, 0x76, 0xd6, 0xb3, 0x8f, 0x8e, 0x38, 0xa2, 0x22, 0xd8, 0xa2,
	}

	type mockFunc func()
	type fields struct {
		client protobuf.CryptoServiceClient
		conn   *grpc.ClientConn
	}
	type args struct {
		ctx     context.Context
		payload HashDataPayload
	}
	tests := []struct {
		name     string
		fields   fields
		mockFunc mockFunc
		args     args
		want     *protobuf.HashDataResponse
		wantErr  bool
	}{
		{
			name: "HashData() succeeds when client returns response without error",
			fields: fields{
				client: mockedClient,
				conn:   &grpc.ClientConn{},
			},
			mockFunc: func() {
				resp := &protobuf.HashDataResponse{
					HashValue: &protobuf.HashDataResponse_HashValueHex{HashValueHex: "840006653e9ac9e95117a15c915caab81662918e925de9e004f774ff82d7079a40d4d27b1b372657c61d46d470304c88c788b3a4527ad074d1dccbee5dbaa99a"},
					Descriptor_: &protobuf.CryptoDescriptor{
						Algorithm: "sha3-512",
					},
				}
				mockedClient.On("HashData", mock.Anything, mock.Anything).
					Return(resp, nil).Once()
			},
			args: args{
				ctx: context.TODO(),
				payload: HashDataPayload{
					Profile: "Default",
					Input:   []byte("Hello world"),
					Metadata: &Metadata{
						Id: "123",
					},
					OutputFormat: OutputFormatHash(protobuf.HashOutputFormat_HASH_OUTPUT_FORMAT_HEX),
				},
			},
			want: &protobuf.HashDataResponse{
				HashValue: &protobuf.HashDataResponse_HashValueHex{HashValueHex: "840006653e9ac9e95117a15c915caab81662918e925de9e004f774ff82d7079a40d4d27b1b372657c61d46d470304c88c788b3a4527ad074d1dccbee5dbaa99a"},
				Descriptor_: &protobuf.CryptoDescriptor{
					Algorithm: "sha3-512",
				},
			},
			wantErr: false,
		},
		{
			name: "HashData() succeeds when client returns raw digest bytes response",
			fields: fields{
				client: mockedClient,
				conn:   &grpc.ClientConn{},
			},
			mockFunc: func() {
				resp := &protobuf.HashDataResponse{
					HashValue: &protobuf.HashDataResponse_HashValueRaw{HashValueRaw: rawDigest},
					Descriptor_: &protobuf.CryptoDescriptor{
						Algorithm: "sha3-256",
					},
				}
				mockedClient.On("HashData", mock.Anything, mock.Anything).
					Return(resp, nil).Once()
			},
			args: args{
				ctx: context.TODO(),
				payload: HashDataPayload{
					Profile:      "Default",
					Input:        []byte("Hello world"),
					OutputFormat: OutputFormatRaw,
					Metadata: &Metadata{
						Id: "123",
					},
				},
			},
			want: &protobuf.HashDataResponse{
				HashValue: &protobuf.HashDataResponse_HashValueRaw{HashValueRaw: rawDigest},
				Descriptor_: &protobuf.CryptoDescriptor{
					Algorithm: "sha3-256",
				},
			},
			wantErr: false,
		},
		{
			name: "HashData() fails when client returns non-nil error",
			fields: fields{
				client: mockedClient,
				conn:   &grpc.ClientConn{},
			},
			mockFunc: func() {
				mockedClient.On("HashData", mock.Anything, mock.Anything).
					Return(&protobuf.HashDataResponse{}, errors.New("some error")).Once()
			},
			args: args{
				ctx: context.TODO(),
				payload: HashDataPayload{
					Profile: "Default",
					Input:   []byte("Hello world"),
					Metadata: &Metadata{
						Id: "123",
					},
					OutputFormat: OutputFormatHash(protobuf.HashOutputFormat_HASH_OUTPUT_FORMAT_HEX),
				},
			},
			want:    &protobuf.HashDataResponse{},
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

			got, err := lib.HashData(tt.args.ctx, tt.args.payload)
			if (err != nil) != tt.wantErr {
				t.Errorf("Library.HashData() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Library.HashData() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestLibrary_HashDataOutputBytes(t *testing.T) {
	tests := []struct {
		name        string
		outputBytes *uint32
	}{
		{name: "omitted"},
		{name: "explicit digest length", outputBytes: proto.Uint32(48)},
		{name: "explicit zero stays present for server validation", outputBytes: proto.Uint32(0)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &mockedGRPCClient{}
			client.On("HashData", mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					req := args.Get(1).(*protobuf.HashDataRequest)
					wire, err := proto.Marshal(req)
					if err != nil {
						t.Fatalf("marshal request: %v", err)
					}
					var decoded protobuf.HashDataRequest
					if err := proto.Unmarshal(wire, &decoded); err != nil {
						t.Fatalf("unmarshal request: %v", err)
					}
					if (decoded.OutputBytes == nil) != (tt.outputBytes == nil) {
						t.Fatalf("unexpected output_bytes presence: %t", decoded.OutputBytes != nil)
					}
					if tt.outputBytes != nil && decoded.GetOutputBytes() != *tt.outputBytes {
						t.Fatalf("output_bytes = %d, want %d", decoded.GetOutputBytes(), *tt.outputBytes)
					}
				}).
				Return(&protobuf.HashDataResponse{}, nil).
				Once()

			_, err := (&Library{client: client}).HashData(context.Background(), HashDataPayload{
				Profile:      "SHAKE",
				Input:        []byte("Hello world"),
				OutputFormat: OutputFormatRaw,
				OutputBytes:  tt.outputBytes,
			})
			if err != nil {
				t.Fatalf("HashData: %v", err)
			}
			client.AssertExpectations(t)
		})
	}
}
