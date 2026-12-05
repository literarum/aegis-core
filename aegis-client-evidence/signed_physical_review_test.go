package aegis

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func artifactDigest(payload string) string {
	h := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(h[:])
}

func signedFixture(t *testing.T, payload string) (PhysicalCheck, ed25519.PublicKey, map[string][]byte) {
	t.Helper()
	v := physicalFixture(time.Now()).Checks[0]
	v.Check.EvidenceSHA256 = artifactDigest(payload)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	pub := key.Public().(ed25519.PublicKey)
	msg, e := PhysicalReviewMessage(v)
	if e != nil {
		t.Fatal(e)
	}
	return v, pub, map[string][]byte{v.Check.ID: ed25519.Sign(key, msg)}
}
func TestSignedPhysicalReviewBindsEveryField(t *testing.T) {
	v, pub, sigs := signedFixture(t, "fixture")
	calls := 0
	check, e := NewSignedPhysicalVerifier(pub, sigs, 7, func(_ context.Context, d string) (io.ReadCloser, error) {
		calls++
		if d != artifactDigest("fixture") {
			t.Fatal("unexpected digest")
		}
		return io.NopCloser(strings.NewReader("fixture")), nil
	})
	if e != nil {
		t.Fatal(e)
	}
	// Constructor owns trust material; caller mutation must not affect it.
	pub[0] ^= 1
	sigs[v.Check.ID][0] ^= 1
	delete(sigs, v.Check.ID)
	if e := check(context.Background(), v); e != nil || calls != 1 {
		t.Fatal(e, calls)
	}
	mutations := []struct {
		name   string
		change func(*PhysicalCheck)
	}{
		{"check ID", func(x *PhysicalCheck) { x.Check.ID = "energy" }},
		{"pass", func(x *PhysicalCheck) { x.Check.Passed = false }},
		{"physical", func(x *PhysicalCheck) { x.Check.PhysicalDevice = false }},
		{"digest", func(x *PhysicalCheck) { x.Check.EvidenceSHA256 = digest("altered") }},
		{"duration", func(x *PhysicalCheck) { x.Check.Duration++ }},
		{"cycles", func(x *PhysicalCheck) { x.Check.Cycles++ }},
		{"platform", func(x *PhysicalCheck) { x.Binding.Platform = "android" }},
		{"OS build", func(x *PhysicalCheck) { x.Binding.OSBuild = "other" }},
		{"device", func(x *PhysicalCheck) { x.Binding.DeviceSHA256 = digest("other") }},
		{"build", func(x *PhysicalCheck) { x.Binding.BuildSHA256 = digest("other") }},
		{"config", func(x *PhysicalCheck) { x.Binding.ConfigSHA256 = digest("other") }},
		{"start", func(x *PhysicalCheck) { x.Started = x.Started.Add(time.Nanosecond) }},
		{"finish", func(x *PhysicalCheck) { x.Finished = x.Finished.Add(time.Nanosecond) }},
		{"attempts", func(x *PhysicalCheck) { x.Attempts++ }},
		{"failures", func(x *PhysicalCheck) { x.FailedAttempts-- }},
		{"footprint", func(x *PhysicalCheck) { x.PeakFootprintBytes++ }},
		{"leak", func(x *PhysicalCheck) { x.LeakOutcome = "observed" }},
	}
	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			x := v
			m.change(&x)
			if e := check(context.Background(), x); e == nil {
				t.Fatal("tampered envelope accepted")
			}
		})
	}
	if calls != 1 {
		t.Fatal("artifact opened without valid signature", calls)
	}
	// Time zones do not change the signed instant.
	v.Started = v.Started.In(time.FixedZone("fixture", 3600))
	v.Finished = v.Finished.UTC()
	if e := check(context.Background(), v); e != nil {
		t.Fatal(e)
	}
}

type reviewReader struct {
	read  func([]byte) (int, error)
	close func() error
}

func (r reviewReader) Read(p []byte) (int, error) { return r.read(p) }
func (r reviewReader) Close() error {
	if r.close != nil {
		return r.close()
	}
	return nil
}

func TestSignedPhysicalReviewArtifactFailures(t *testing.T) {
	v, pub, sigs := signedFixture(t, "fixture")
	cases := []struct {
		name   string
		limit  int64
		opener PhysicalArtifactOpener
	}{
		{"wrong hash", 7, func(context.Context, string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("altered")), nil
		}},
		{"truncated", 7, func(context.Context, string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("fix")), nil
		}},
		{"oversize", 6, func(context.Context, string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("fixture")), nil
		}},
		{"empty", 7, func(context.Context, string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("")), nil }},
		{"missing", 7, func(context.Context, string) (io.ReadCloser, error) { return nil, errors.New("private path") }},
		{"nil stream", 7, func(context.Context, string) (io.ReadCloser, error) { return nil, nil }},
		{"no progress", 7, func(context.Context, string) (io.ReadCloser, error) {
			return reviewReader{read: func([]byte) (int, error) { return 0, nil }}, nil
		}},
		{"read error", 7, func(context.Context, string) (io.ReadCloser, error) {
			return reviewReader{read: func([]byte) (int, error) { return 0, errors.New("private path") }}, nil
		}},
		{"read panic", 7, func(context.Context, string) (io.ReadCloser, error) {
			return reviewReader{read: func([]byte) (int, error) { panic("private path") }}, nil
		}},
		{"close error", 7, func(context.Context, string) (io.ReadCloser, error) {
			return reviewReader{read: strings.NewReader("fixture").Read, close: func() error { return errors.New("private path") }}, nil
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			check, e := NewSignedPhysicalVerifier(pub, sigs, c.limit, c.opener)
			if e != nil {
				t.Fatal(e)
			}
			e = check(context.Background(), v)
			if e == nil || strings.Contains(e.Error(), "private path") {
				t.Fatal("unexpected result", e)
			}
		})
	}
}
func TestSignedPhysicalReviewCancellationAndTrust(t *testing.T) {
	v, pub, sigs := signedFixture(t, "fixture")
	calls := 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	open := func(context.Context, string) (io.ReadCloser, error) {
		calls++
		return reviewReader{read: func(p []byte) (int, error) { cancel(); return copy(p, "fixture"), io.EOF }}, nil
	}
	check, e := NewSignedPhysicalVerifier(pub, sigs, 7, open)
	if e != nil {
		t.Fatal(e)
	}
	if e = check(ctx, v); !errors.Is(e, context.Canceled) || calls != 1 {
		t.Fatal(e, calls)
	}
	if e = check(ctx, v); !errors.Is(e, context.Canceled) || calls != 1 {
		t.Fatal(e, calls)
	}
	if _, e = NewSignedPhysicalVerifier(make(ed25519.PublicKey, 32), sigs, 7, open); e == nil {
		t.Fatal("dummy key accepted")
	}
	if _, e = NewSignedPhysicalVerifier(pub, map[string][]byte{"unknown": make([]byte, 64)}, 7, open); e == nil {
		t.Fatal("unknown signature accepted")
	}
	if _, e = NewSignedPhysicalVerifier(pub, sigs, 0, open); e == nil {
		t.Fatal("unbounded budget accepted")
	}
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	check, e = NewSignedPhysicalVerifier(other, sigs, 7, open)
	if e != nil {
		t.Fatal(e)
	}
	if e = check(context.Background(), v); e == nil || calls != 1 {
		t.Fatal("untrusted signature accepted", e, calls)
	}
}
