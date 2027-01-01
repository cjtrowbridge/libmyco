// Exercise the public library from a separate module.
// Panic on contract violations so the build cannot report false success.
package main

import (
	"context"
	"os"

	"github.com/cjtrowbridge/libmyco/myco"
)

func main() {
	if len(os.Args) > 1 {
		child(os.Args[1])
		return
	}
	processChecks()
	contacts()
	groups()
	delayed()
	directoryCheckpoint()
	publications()
	replicas()
	withdrawal()
	blocks()
	credentials()
	node, err := myco.Open(context.Background(), myco.Config{})
	if err != nil {
		panic(err)
	}
	select {
	case <-node.Done():
		panic("node closed before Close")
	default:
	}
	err = node.Close()
	if err != nil {
		panic(err)
	}
	select {
	case <-node.Done():
	default:
		panic("Close did not signal shutdown")
	}
}
