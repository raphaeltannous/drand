package client

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/drand/kyber"
	bls "github.com/drand/kyber-bls12381"
	"github.com/drand/kyber/pairing"
	"github.com/drand/kyber/sign"
	"github.com/drand/kyber/sign/tbls"
)

var urls = []string{
	"https://api.drand.sh",
	"https://api2.drand.sh",
	"https://api3.drand.sh",
}

type networkType int

const (
	DefaultNetwork networkType = iota
	QuicknetNetwork
)

func (t networkType) ChainHash() string {
	switch t {
	case DefaultNetwork:
		return "8990e7a9aaed2ffed73dbd7092123d6f289930540d7651336225dc172e51b2ce"
	case QuicknetNetwork:
		return "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
	}

	return ""
}

func (t networkType) Id() string {
	switch t {
	case DefaultNetwork:
		return "default"
	case QuicknetNetwork:
		return "quicknet"
	}
	return ""
}

func (t networkType) String() string {
	return t.Id()
}

func (t networkType) PublicKey() (kyber.Point, error) {
	suite := bls.NewBLS12381Suite()

	switch t {
	case DefaultNetwork:
		publicKeyBytes := []byte{0x86, 0x8f, 0x0, 0x5e, 0xb8, 0xe6, 0xe4, 0xca, 0xa, 0x47, 0xc8, 0xa7, 0x7c, 0xea, 0xa5, 0x30, 0x9a, 0x47, 0x97, 0x8a, 0x7c, 0x71, 0xbc, 0x5c, 0xce, 0x96, 0x36, 0x6b, 0x5d, 0x7a, 0x56, 0x99, 0x37, 0xc5, 0x29, 0xee, 0xda, 0x66, 0xc7, 0x29, 0x37, 0x84, 0xa9, 0x40, 0x28, 0x1, 0xaf, 0x31}
		publicKey := suite.G1().Point()
		if err := publicKey.UnmarshalBinary(publicKeyBytes); err != nil {
			return nil, fmt.Errorf("failed to unmarshal public key: %w", err)
		}

		return publicKey, nil
	case QuicknetNetwork:
		publicKeyBytes := []byte{0x83, 0xcf, 0xf, 0x28, 0x96, 0xad, 0xee, 0x7e, 0xb8, 0xb5, 0xf0, 0x1f, 0xca, 0xd3, 0x91, 0x22, 0x12, 0xc4, 0x37, 0xe0, 0x7, 0x3e, 0x91, 0x1f, 0xb9, 0x0, 0x22, 0xd3, 0xe7, 0x60, 0x18, 0x3c, 0x8c, 0x4b, 0x45, 0xb, 0x6a, 0xa, 0x6c, 0x3a, 0xc6, 0xa5, 0x77, 0x6a, 0x2d, 0x10, 0x64, 0x51, 0xd, 0x1f, 0xec, 0x75, 0x8c, 0x92, 0x1c, 0xc2, 0x2b, 0xe, 0x17, 0xe6, 0x3a, 0xaf, 0x4b, 0xcb, 0x5e, 0xd6, 0x63, 0x4, 0xde, 0x9c, 0xf8, 0x9, 0xbd, 0x27, 0x4c, 0xa7, 0x3b, 0xab, 0x4a, 0xf5, 0xa6, 0xe9, 0xc7, 0x6a, 0x4b, 0xc0, 0x9e, 0x76, 0xea, 0xe8, 0x99, 0x1e, 0xf5, 0xec, 0xe4, 0x5a}
		publicKey := suite.G2().Point()
		if err := publicKey.UnmarshalBinary(publicKeyBytes); err != nil {
			return nil, fmt.Errorf("failed to unsmarshal public key: %w", err)
		}

		return publicKey, nil
	}

	return nil, nil
}

func (t networkType) thresholdScheme(suite pairing.Suite) sign.ThresholdScheme {
	switch t {
	case DefaultNetwork:
		return tbls.NewThresholdSchemeOnG2(suite)
	case QuicknetNetwork:
		return tbls.NewThresholdSchemeOnG1(suite)
	}

	return nil
}

type DrandNetwork struct {
	publicKey kyber.Point

	thresholdScheme sign.ThresholdScheme

	networkType
}

func NewDrandNetwork(t networkType) (*DrandNetwork, error) {
	suite := bls.NewBLS12381Suite()

	publicKey, err := t.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal public key: %w", err)
	}

	return &DrandNetwork{
		publicKey:       publicKey,
		thresholdScheme: t.thresholdScheme(suite),
		networkType:     t,
	}, nil
}

func (dn *DrandNetwork) FetchLatestRound() (*DrandRound, error) {
	return dn.fetchRound("latest")
}

func (dn *DrandNetwork) FetchRound(round uint64) (*DrandRound, error) {
	return dn.fetchRound(strconv.FormatUint(round, 10))
}

func (dn *DrandNetwork) fetchRound(targetRound string) (*DrandRound, error) {
	ctx, cancel := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)
	defer cancel()

	type responseResult struct {
		drandRound *DrandRound
		err        error
	}

	responseCh := make(chan responseResult, len(urls))

	for _, baseUrl := range urls {
		go func() {
			drandRound, err := dn.fetch(ctx, baseUrl, targetRound)

			responseCh <- responseResult{
				drandRound,
				err,
			}
		}()
	}

	var errs []error

	for range urls {
		select {
		case response := <-responseCh:
			if response.err == nil {
				return response.drandRound, nil
			}

			errs = append(errs, response.err)
		case <-ctx.Done():
			errs = append(errs, ctx.Err())
			return nil, errors.Join(errs...)
		}
	}

	return nil, errors.Join(errs...)
}

func (dn *DrandNetwork) fetch(ctx context.Context, baseUrl, targetRound string) (*DrandRound, error) {
	requestUrl, err := url.JoinPath(baseUrl, "v2", "beacons", dn.Id(), "rounds", targetRound)
	if err != nil {
		return nil, fmt.Errorf("failed to join url path: %w", err)
	}

	request, err := http.NewRequestWithContext(ctx, "GET", requestUrl, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create the http request: %w", err)
	}

	client := &http.Client{}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("failed to execute the http request: %w", err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status: %s", response.Status)
	}

	var round *DrandRound
	decoder := jsontext.NewDecoder(response.Body, nil)
	err = json.UnmarshalDecode(decoder, &round, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to decode json response: %w", err)
	}

	return round, nil
}

func (dn *DrandNetwork) VerifyRound(round *DrandRound) error {
	message, err := round.Message(dn.networkType)
	if err != nil {
		return fmt.Errorf("failed to get round's message: %w", err)
	}

	signature, err := round.GetSignature()
	if err != nil {
		return fmt.Errorf("failed to get round's signature: %w", err)
	}

	return dn.thresholdScheme.VerifyRecovered(dn.publicKey, message, signature)
}
