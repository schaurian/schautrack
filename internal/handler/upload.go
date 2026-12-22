package handler

import (
	"errors"
	"net"
	"os"
	"time"
)

// Deadlines for the routes that take a file: the AI photo estimate (session
// and /api/v1) and the account import. Mounted with middleware.UploadDeadline;
// every other route keeps the server's 15 s read / 60 s write timeouts.
const (
	// UploadReadTimeout bounds the body upload. The largest accepted body is
	// ~15 MB (an estimate) or MaxImportBytes (an import); 5 minutes carries
	// either at about 400 kbit/s, a poor mobile uplink.
	UploadReadTimeout = 5 * time.Minute
	// UploadWriteTimeout bounds the whole exchange: the upload, then the AI
	// provider call (up to 60 s) or the import's restore transaction.
	UploadWriteTimeout = UploadReadTimeout + 90*time.Second
)

// UploadTimeoutMessage is the legacy-surface error for a body that did not
// arrive before the read deadline.
const UploadTimeoutMessage = "The upload took too long. Check your connection and try again."

// isReadTimeout reports whether a request-body read failed because the
// connection's read deadline passed. That is the client's connection being too
// slow, not a malformed request, so it answers 408 instead of 400.
func isReadTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
