package dbtest

import (
	"context"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"
)

// QueryCounter is a pgx.QueryTracer that records every statement a pool runs,
// so a test can pin how many queries a request costs. Hand it to
// database.NewPoolWithTracer. Safe for concurrent use: handlers fan reads out
// over goroutines.
type QueryCounter struct {
	mu      sync.Mutex
	queries []string
}

// TraceQueryStart implements pgx.QueryTracer.
func (c *QueryCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	c.mu.Lock()
	c.queries = append(c.queries, strings.Join(strings.Fields(data.SQL), " "))
	c.mu.Unlock()
	return ctx
}

// TraceQueryEnd implements pgx.QueryTracer.
func (c *QueryCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// Reset forgets everything recorded so far.
func (c *QueryCounter) Reset() {
	c.mu.Lock()
	c.queries = nil
	c.mu.Unlock()
}

// Queries returns the statements recorded since the last Reset, whitespace
// collapsed, in the order they started.
func (c *QueryCounter) Queries() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.queries...)
}

// Count returns how many recorded statements contain substr ("" counts all).
func (c *QueryCounter) Count(substr string) int {
	n := 0
	for _, q := range c.Queries() {
		if strings.Contains(q, substr) {
			n++
		}
	}
	return n
}
