// Check CID addressing and restart without any network or publishing key.
// This consumer uses only public operations on its synthetic block.
package main

import (
	"context"
	"os"

	"github.com/cjtrowbridge/libmyco/myco"
)

func blocks() {
	ctx := context.Background()
	root, err := os.MkdirTemp("", "libmyco-blocks-")
	check(err)
	defer os.RemoveAll(root)
	limited, err := myco.Open(ctx, myco.Config{DataDir: root, StorageBytes: 1})
	check(err)
	_, err = limited.PutBlock(ctx, []byte("too big"))
	if err != myco.ErrBudget {
		panic("quota bypass")
	}
	check(limited.Close())
	cfg := myco.Config{DataDir: root}
	n, err := myco.Open(ctx, cfg)
	check(err)
	data := []byte("hello world")
	id, err := n.PutBlock(ctx, data)
	check(err)
	if id != "bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e" {
		panic("wrong raw CID")
	}
	if n.ImportBlock(ctx, id, data[:4]) != myco.ErrBlock {
		panic("accepted wrong data")
	}
	check(n.Close())
	n, err = myco.Open(ctx, cfg)
	check(err)
	defer n.Close()
	check(n.ImportBlock(ctx, id, data))
	read, err := n.Block(ctx, id)
	check(err)
	if string(read) != "hello world" {
		panic("changed block")
	}
	check(n.Close())
}
