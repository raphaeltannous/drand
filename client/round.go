package client

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sync"
)

type DrandRound struct {
	Round             uint64 `json:"round"`
	Signature         string `json:"signature"`
	PreviousSignature string `json:"previous_signature"`

	signatureOnce sync.Once
	signature     []byte

	previousSignatureOnce sync.Once
	previousSignature     []byte

	randomnessOnce sync.Once
	randomness     []byte

	messageOnce sync.Once
	message     []byte

	roundBigEndianOnce sync.Once
	roundBigEndian     []byte
}

func (r *DrandRound) GetRound() uint64 {
	return r.Round
}

func (r *DrandRound) RoundToBigEndian() []byte {
	r.roundBigEndianOnce.Do(func() {
		roundBytes := make([]byte, 8)
		binary.BigEndian.PutUint64(roundBytes, r.Round)

		r.roundBigEndian = roundBytes
	})

	return r.roundBigEndian
}

func (r *DrandRound) Message(t networkType) ([]byte, error) {
	var err error
	r.messageOnce.Do(func() {
		previousSignature, innerErr := r.GetPreviousSignature()
		if err != nil {
			err = innerErr
			return
		}

		roundBytes := r.RoundToBigEndian()

		h := sha256.New()
		if t == DefaultNetwork {
			h.Write(previousSignature)
		}
		h.Write(roundBytes[:])

		r.message = h.Sum(nil)
	})

	return r.message, nil
}

func (r *DrandRound) GetRandomness() ([]byte, error) {
	var err error
	r.randomnessOnce.Do(func() {
		signature, innerErr := r.GetSignature()
		if innerErr != nil {
			err = innerErr
			return
		}

		kdf := sha256.New()
		kdf.Write(signature)

		r.randomness = kdf.Sum(nil)
	})

	return r.randomness, err
}

func (r *DrandRound) GetSignature() ([]byte, error) {
	var err error
	r.signatureOnce.Do(func() {
		r.signature, err = hex.DecodeString(r.Signature)
	})

	return r.signature, err
}

func (r *DrandRound) GetPreviousSignature() ([]byte, error) {
	var err error
	r.previousSignatureOnce.Do(func() {
		r.previousSignature, err = hex.DecodeString(r.PreviousSignature)
	})

	return r.previousSignature, err
}
