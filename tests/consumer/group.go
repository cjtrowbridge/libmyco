// Build isolated, consenting rosters with independent node stores.
// Check cross-member attribution and removal across a partition.
package main

import (
	"context"
	"crypto/rand"
	"github.com/cjtrowbridge/libmyco/myco"
	"os"
)

func groups() {
	ctx := context.Background()
	var nodes [4]*myco.Node
	var ids [4]string
	for i := range nodes {
		root, err := os.MkdirTemp("", "group-")
		check(err)
		defer os.RemoveAll(root)
		n, err := myco.Open(ctx, myco.Config{DataDir: root})
		check(err)
		defer n.Close()
		nodes[i] = n
		key := make([]byte, 32)
		rand.Read(key)
		ids[i], err = n.CreateToxIdentity(ctx, key)
		check(err)
	}
	var links [4][4]*myco.ToxSession
	var rooms [4]*myco.Group
	join := func(roster []int) {
		var invitations [4][32]byte
		rand.Read(invitations[0][:])
		for _, i := range roster {
			for _, j := range roster {
				if i >= j {
					continue
				}
				check(nodes[i].SetContact(ctx, ids[i], ids[j], myco.Approved))
				check(nodes[j].SetContact(ctx, ids[j], ids[i], myco.Approved))
				if i == 0 {
					invitations[j] = provision(ctx, nodes[i], nodes[j], ids[i], ids[j], "file-invite", invitations[0])
				}
				links[i][j], links[j][i] = connectChat(ctx, nodes[i], nodes[j], ids[i], ids[j])
			}
		}
		for _, i := range roster {
			var peers []*myco.ToxSession
			for _, j := range roster {
				if j != i {
					peers = append(peers, links[i][j])
				}
			}
			g, err := myco.JoinGroup(ctx, invitations[i], peers...)
			clear(invitations[i][:])
			check(err)
			rooms[i] = g
		}
	}
	send := func(text string) {
		packets, err := rooms[0].Send(ctx, text)
		check(err)
		for j := 1; j < 4; j++ {
			e, err := links[j][0].Receive(ctx, packets[j-1].Packet)
			check(err)
			if e.Group != rooms[j] || e.Text != text {
				panic("group delivery")
			}
			_, err = links[0][j].Receive(ctx, e.Reply)
			check(err)
		}
	}
	join([]int{0, 1, 2, 3})
	send("first roster")
	stale, err := rooms[3].Send(ctx, "partition")
	check(err)
	for _, g := range rooms[:3] {
		g.Leave()
	}
	join([]int{0, 1, 2})
	_, err = links[0][1].Receive(ctx, stale[0].Packet)
	if err == nil {
		panic("stale author")
	}
	packets, err := rooms[0].Send(ctx, "after removal")
	check(err)
	if len(packets) != 2 {
		panic("incorrect recipients")
	}
	_, err = links[3][0].Receive(ctx, packets[0].Packet)
	if err == nil {
		panic("old member read new group")
	}
	for _, g := range rooms {
		g.Leave()
	}
	join([]int{0, 1, 2, 3})
	send("fresh invitation")
}
