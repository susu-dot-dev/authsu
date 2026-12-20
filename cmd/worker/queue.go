//go:build js && wasm

package main

import (
	"context"
	"fmt"

	"github.com/syumai/workers-go/cloudflare"
	"github.com/syumai/workers-go/cloudflare/queues"
)

// syncQueueBinding is the producer binding in wrangler.jsonc.
const syncQueueBinding = "SYNC_QUEUE"

// queueSender sends each message as one text message and returns only once the queue has stored it. The
// binding is resolved per call because the runtime's env belongs to the invocation being served.
type queueSender string

// Send returns the queue's rejection, or the context's error, so a caller can leave its work pending.
func (q queueSender) Send(ctx context.Context, body string) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("queue send: %w", err)
	}

	producer, err := queues.NewProducer(string(q))
	if err != nil {
		return fmt.Errorf("open queue binding: %w", err)
	}

	err = producer.SendText(body)
	if err != nil {
		return fmt.Errorf("queue send: %w", err)
	}

	return nil
}

// waitUntil allows task to continue after the response without blocking it.
func waitUntil(task func()) { cloudflare.WaitUntil(task) }
