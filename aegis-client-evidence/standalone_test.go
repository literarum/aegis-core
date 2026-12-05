package aegis

import (
 "crypto/sha256"
 "encoding/hex"
 "time"
)

// Synthetic fixtures; never use a real device, key, hostname or credential.
var start = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)

func digest(id string) string {
 h := sha256.Sum256([]byte("client-evidence-fixture:" + id))
 return hex.EncodeToString(h[:])
}
