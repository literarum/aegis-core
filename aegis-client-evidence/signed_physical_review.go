package aegis

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
)

// PhysicalArtifactOpener opens the exact digest-addressed evidence stream.
// Open, Read and Close must honor cancellation or return within the caller's
// deadline. No goroutine or network operation is started by this package.
type PhysicalArtifactOpener func(context.Context, string) (io.ReadCloser, error)

// PhysicalReviewMessage is the versioned, unambiguous binary envelope signed
// by an independently trusted reviewer. Strings use a uint32 big-endian length;
// integers are uint64 big-endian (Unix seconds use two's-complement int64).
// Times encode UTC instants as seconds and nanoseconds; bools encode 0/1.
// Sign this exact byte sequence, not a rendered JSON record or a naked hash.
func PhysicalReviewMessage(v PhysicalCheck) ([]byte, error) {
	c := v.Check
	b := v.Binding
	known := false
	for _, id := range clientChecks {
		if id == c.ID {
			known = true
			break
		}
	}
	if !known || !bindingValid(b) || !nonzeroDigest(c.EvidenceSHA256) || c.Duration < 0 || v.FailedAttempts > v.Attempts || v.Started.IsZero() || v.Finished.IsZero() || !v.Started.UTC().Before(v.Finished.UTC()) {
		return nil, errors.New("invalid physical review envelope")
	}
	switch v.LeakOutcome {
	case "", "none", "observed", "unknown":
	default:
		return nil, errors.New("invalid leakage outcome")
	}
	out := []byte("AEGIS-PHYSICAL-REVIEW-V1\x00")
	str := func(s string) { out = binary.BigEndian.AppendUint32(out, uint32(len(s))); out = append(out, s...) }
	num := func(n uint64) { out = binary.BigEndian.AppendUint64(out, n) }
	boolean := func(x bool) {
		if x {
			out = append(out, 1)
		} else {
			out = append(out, 0)
		}
	}
	str(c.ID)
	boolean(c.Passed)
	boolean(c.PhysicalDevice)
	str(c.EvidenceSHA256)
	num(uint64(c.Duration))
	num(c.Cycles)
	str(b.Platform)
	str(b.OSBuild)
	str(b.DeviceSHA256)
	str(b.BuildSHA256)
	str(b.ConfigSHA256)
	num(uint64(v.Started.Unix()))
	num(uint64(v.Started.Nanosecond()))
	num(uint64(v.Finished.Unix()))
	num(uint64(v.Finished.Nanosecond()))
	num(v.Attempts)
	num(v.FailedAttempts)
	num(v.PeakFootprintBytes)
	str(v.LeakOutcome)
	return out, nil
}

// NewSignedPhysicalVerifier checks an independently pinned reviewer key,
// signature over the exact envelope, and SHA-256 of the actual nonempty
// artifact. It owns copies of the public key and signatures. maxBytes is a
// caller-defined per-artifact budget, not a physical qualification limit.
// A trusted signature attests review; it cannot prove the reviewer was honest
// or that a physical test occurred. Key provisioning and revocation are external.
func NewSignedPhysicalVerifier(key ed25519.PublicKey, signatures map[string][]byte, maxBytes int64, open PhysicalArtifactOpener) (PhysicalEvidenceVerifier, error) {
	if !provisionedSigningKey(key) || len(signatures) > len(clientChecks) || maxBytes <= 0 || maxBytes == math.MaxInt64 || open == nil {
		return nil, errors.New("invalid physical verifier prerequisites")
	}
	pinned := append(ed25519.PublicKey(nil), key...)
	reviewed := make(map[string][]byte, len(signatures))
	for id, sig := range signatures {
		known := false
		for _, k := range clientChecks {
			if k == id {
				known = true
				break
			}
		}
		if !known || len(sig) != ed25519.SignatureSize {
			return nil, errors.New("invalid review signature inventory")
		}
		reviewed[id] = append([]byte(nil), sig...)
	}
	return func(ctx context.Context, v PhysicalCheck) error {
		if nilBoundary(ctx) {
			return errors.New("missing verification context")
		}
		if e := ctx.Err(); e != nil {
			return e
		}
		message, e := PhysicalReviewMessage(v)
		if e != nil {
			return e
		}
		if !ed25519.Verify(pinned, message, reviewed[v.Check.ID]) {
			return errors.New("physical review signature invalid")
		}
		return callPhysicalVerifier(ctx, v, func(ctx context.Context, v PhysicalCheck) error {
			return verifyPhysicalArtifact(ctx, v.Check.EvidenceSHA256, maxBytes, open)
		})
	}, nil
}

func verifyPhysicalArtifact(ctx context.Context, digest string, maxBytes int64, open PhysicalArtifactOpener) (err error) {
	if e := ctx.Err(); e != nil {
		return e
	}
	r, e := open(ctx, digest)
	if r != nil {
		defer func() {
			if r.Close() != nil && err == nil {
				err = errors.New("physical artifact close failed")
			}
			if err == nil {
				err = ctx.Err()
			}
		}()
	}
	if e != nil || r == nil {
		return errors.New("physical artifact unavailable")
	}
	limited := io.LimitedReader{R: r, N: maxBytes + 1}
	h := sha256.New()
	buf := make([]byte, 32*1024)
	var size int64
	for {
		if e := ctx.Err(); e != nil {
			return e
		}
		n, e := limited.Read(buf)
		if n < 0 || n > len(buf) {
			return errors.New("invalid artifact reader")
		}
		if n > 0 {
			size += int64(n)
			if size > maxBytes {
				return errors.New("physical artifact exceeds budget")
			}
			_, _ = h.Write(buf[:n])
		}
		if canceled := ctx.Err(); canceled != nil {
			return canceled
		}
		if e == io.EOF {
			break
		}
		if e != nil || n == 0 {
			return errors.New("physical artifact read failed")
		}
	}
	if size == 0 || hex.EncodeToString(h.Sum(nil)) != digest {
		return errors.New("physical artifact digest mismatch")
	}
	return nil
}
