package cryptobrokerclientgo

import (
	"context"
	"fmt"

	protobuf "github.com/open-crypto-broker/crypto-broker-client-go/internal/gen/cryptobroker/v1"
)

type OutputFormatHash protobuf.HashOutputFormat

const (
	OutputFormatRaw OutputFormatHash = OutputFormatHash(protobuf.HashOutputFormat_HASH_OUTPUT_FORMAT_RAW)
	OutputFormatHex OutputFormatHash = OutputFormatHash(protobuf.HashOutputFormat_HASH_OUTPUT_FORMAT_HEX)
)

var ErrInvalidHashOutputFormat = fmt.Errorf("invalid hash output format, must be either %v or %v", OutputFormatRaw, OutputFormatHex)

// HashingOpts defines all required data that need to be provided in order to invoke hashing.
// The Metadata field is optional and will be created automatically if not provided.
type HashDataPayload struct {
	// Profile one of supported by crypto broker cryptogaphic profiles
	Profile string

	// Input any arbitrary bytes that are meant to be hashed using the hashing algorithm from the profile
	Input []byte

	// OutputFormat defines the format of the hash output, either raw digest bytes or hex string
	OutputFormat OutputFormatHash

	// (Optional) Metadata to track the request back
	Metadata *Metadata

	// OutputBytes requests a digest length in bytes for a SHAKE profile.
	// Leave nil to use the server's default for the selected profile.
	OutputBytes *uint32
}

// HashData performs logic that results in hashing provided bytes using crypto broker.
// As result it returns hash of provided bytes and non-nil error if any.
func (lib *Library) HashData(ctx context.Context, payload HashDataPayload) (*protobuf.HashDataResponse, error) {
	if err := validateHashDataPayload(payload); err != nil {
		return nil, err
	}

	req := &protobuf.HashDataRequest{
		Profile:     payload.Profile,
		Input:       payload.Input,
		Metadata:    newProtoMetadata(payload.Metadata),
		OutputBytes: payload.OutputBytes,
	}

	switch payload.OutputFormat {
	case OutputFormatRaw:
		req.OutputFormat = protobuf.HashOutputFormat_HASH_OUTPUT_FORMAT_RAW
	case OutputFormatHex:
		req.OutputFormat = protobuf.HashOutputFormat_HASH_OUTPUT_FORMAT_HEX
	default:
		return nil, ErrInvalidHashOutputFormat
	}

	return lib.client.HashData(ctx, req)
}
