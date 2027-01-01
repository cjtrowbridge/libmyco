// Simulate terminal routing with independent authority, provider and reader.
// No live discovery, dial or implicit announcement from a subscription.
package myco

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestDSC002ProviderLookup(t *testing.T) {
	ctx := t.Context()
	source, router := testNode(t, t.TempDir()), testNode(t, t.TempDir())
	local := randomKey()
	peer, err := source.CreateIPFSIdentity(ctx, local)
	requireOK(t, err)
	address, err := source.CreateOnionIdentity(ctx, local)
	requireOK(t, err)
	id, err := source.GenerateCredentials(ctx, local)
	requireOK(t, err)
	p, err := source.Publish(ctx, id, sampleFeed(), time.Now().Add(time.Hour))
	requireOK(t, err)
	for _, keys := range [][2][]byte{{nil, local}, {local, nil}, {local, local}} {
		_, err = source.Advertise(ctx, p.Name, keys[0], keys[1])
		if err == nil {
			t.Fatal("unexpected advertisement")
		}
	}
	requireOK(t, source.AllowSharing(ctx, id, p.Name, 1))
	ad, err := source.Advertise(ctx, p.Name, local, local)
	requireOK(t, err)
	if router.RememberProvider(ctx, p.Name, p.Name, ad) != ErrRouting {
		t.Fatal("sender substitution")
	}
	if router.RememberProvider(ctx, vectorName, peer, ad) != ErrRecord {
		t.Fatal("author substitution")
	}
	requireOK(t, router.RememberProvider(ctx, p.Name, peer, ad))
	requireOK(t, router.RememberProvider(ctx, p.Name, peer, ad))
	if len(router.providers) != 1 {
		t.Fatal("duplicate")
	}
	query, err := ValueRequest(p.Name)
	requireOK(t, err)
	if !bytes.HasPrefix(query, []byte("\x30\x08\x01\x12\x2c/ipns/\x00\x24\x08\x01\x12\x20")) {
		t.Fatal("binary ID")
	}
	answer, err := router.RoutingReply(ctx, query)
	requireOK(t, err)
	r, signed, err := ReadValue(p.Name, answer)
	if err != nil || !bytes.Equal(signed, p.Signed) || r.Root != p.Root {
		t.Fatal("bad record", err)
	}
	for i := range answer {
		bad := bytes.Clone(answer)
		bad[i] ^= 1
		_, _, err = ReadValue(p.Name, bad)
		if err == nil {
			t.Fatal("changed answer", i)
		}
	}
	ask, err := ProviderRequest(r.Root)
	requireOK(t, err)
	response, err := router.RoutingReply(ctx, ask)
	requireOK(t, err)
	hints, err := ReadProviders(r.Root, response)
	if err != nil || !slices.Equal(hints, []Provider{{peer, address}}) {
		t.Fatal("wrong provider", err)
	}
	for _, bad := range [][]byte{nil, make([]byte, MaxBlockFrame+1), query, append(bytes.Clone(response), 1), framed(append(unframe(response), unframe(response)[len(unframe(ask)):]...))} {
		_, err = ReadProviders(r.Root, bad)
		if err != ErrRouting {
			t.Fatal("malformed hints", err)
		}
	}
	for i := range ad.Message {
		changed := Advertisement{ad.Signed, bytes.Clone(ad.Message)}
		changed.Message[i] ^= 1
		if router.RememberProvider(ctx, p.Name, peer, changed) == nil {
			t.Fatal("altered address", i)
		}
	}
	raw, err := source.Block(ctx, r.Root)
	requireOK(t, err)
	cid, err := FeedBlock(r.Root, raw)
	if err != nil || cid != p.FeedCID {
		t.Fatal("root binding", err)
	}
	for _, bad := range [][]byte{nil, raw[:len(raw)-1], make([]byte, 513)} {
		_, err = FeedBlock(blockID(directoryCodec, bad), bad)
		if err != ErrBlock {
			t.Fatal("unknown layout")
		}
	}
	key, _ := rootKey(r.Root)
	pinned, err := nameKey(peer)
	requireOK(t, err)
	moved := providerPeer(pinned, onionAddress([32]byte{9}))
	if router.RememberProvider(ctx, p.Name, peer, Advertisement{ad.Signed, framed(protoBytes(route(addProvider, key), 74, moved))}) != ErrConflict {
		t.Fatal("address substitution")
	}
	_, err = ReadProviders(r.Root, framed(protoBytes(route(providerQuery, key), 74, nil)))
	if err != ErrRouting {
		t.Fatal("empty address")
	}
	other := providerPeer(AccountID([32]byte{5}), address)
	altered := Advertisement{ad.Signed, framed(protoBytes(route(addProvider, key), 74, other))}
	requireOK(t, router.RememberProvider(ctx, p.Name, AccountID{5}.Name(), altered))
	requireOK(t, router.ForgetProvider(ctx, p.Name, AccountID{5}.Name()))
	original := r
	r.Expires = r.Expires.Add(time.Hour)
	wrong := Advertisement{r.sign(source.active[id].key), ad.Message}
	if router.RememberProvider(ctx, p.Name, peer, wrong) != ErrConflict {
		t.Fatal("equivocation")
	}
	r.Sequence = 0
	wrong.Signed = r.sign(source.active[id].key)
	if router.RememberProvider(ctx, p.Name, peer, wrong) != ErrRecord {
		t.Fatal("sequence")
	}
	r.Sequence = 2
	wrong.Signed = r.sign(source.active[id].key)
	requireOK(t, router.RememberProvider(ctx, p.Name, peer, wrong))
	if router.RememberProvider(ctx, p.Name, peer, ad) != ErrRollback {
		t.Fatal("rollback")
	}
	router.expireProviders(time.Now().Add(31 * time.Minute))
	_, err = router.RoutingReply(ctx, query)
	if err != ErrUnavailable {
		t.Fatal("stale")
	}
	requireOK(t, source.StopSharing(ctx, id, p.Name))
	_, err = source.Advertise(ctx, p.Name, local, local)
	if err != ErrPrivate {
		t.Fatal("former grant")
	}
	original.Expires = time.Now().Add(-time.Hour)
	stale := original.sign(source.active[id].key)
	file := filepath.Join(source.path(), sequencePrefix(p.Name)+"1")
	requireOK(t, os.WriteFile(file, append([]byte(p.FeedCID), stale...), 0600))
	requireOK(t, source.AllowSharing(ctx, id, p.Name, 1))
	_, err = source.Advertise(ctx, p.Name, local, local)
	if err != ErrExpired {
		t.Fatal("advertised archive", err)
	}
}

func TestRES001TerminalLimits(t *testing.T) {
	ctx := t.Context()
	n := testNode(t, t.TempDir())
	for _, msg := range [][]byte{nil, {2, 8, 1}, framed([]byte{8, 3, 18, 0})} {
		_, err := n.RoutingReply(ctx, msg)
		if err != ErrRouting {
			t.Fatal("bad request")
		}
	}
	_, err := ValueRequest("")
	if err != ErrRouting {
		t.Fatal(err)
	}
	_, _, err = ReadValue("", nil)
	if err != ErrRouting {
		t.Fatal(err)
	}
	_, err = ProviderRequest(helloCID)
	if err != ErrRouting {
		t.Fatal(err)
	}
	_, err = ReadProviders("", nil)
	if err != ErrRouting {
		t.Fatal(err)
	}
	p, err := n.GenerateCredentials(ctx, randomKey())
	requireOK(t, err)
	root := blockID(directoryCodec, []byte("root"))
	ask, _ := ProviderRequest(root)
	_, err = ReadProviders(root, ask)
	if err != ErrUnavailable {
		t.Fatal("missing provider")
	}
	record := Record{p.Name(), root, 1, time.Now().Add(time.Hour)}
	signed := record.sign(n.active[p].key)
	key, _ := rootKey(root)
	var ad Advertisement
	for i := 1; i <= 21; i++ {
		peer := AccountID{byte(i)}
		raw := providerPeer(peer, onionAddress(peer))
		ad = Advertisement{signed, framed(protoBytes(route(addProvider, key), 74, raw))}
		err = n.RememberProvider(ctx, p.Name(), peer.Name(), ad)
		if i <= 20 && err != nil || i == 21 && err != ErrBudget {
			t.Fatal("limit", i, err)
		}
	}
	for len(n.providers) < 64 {
		n.providers = append(n.providers, listing{until: record.Expires, record: Record{Expires: record.Expires}})
	}
	n.providers[0].record.Name = "different"
	if n.RememberProvider(ctx, p.Name(), AccountID{21}.Name(), ad) != ErrBudget {
		t.Fatal("global limit")
	}
	requireOK(t, n.Close())
	_, err = n.RoutingReply(ctx, ask)
	if err != ErrClosed || n.RememberProvider(ctx, p.Name(), "", ad) != ErrClosed || n.ForgetProvider(ctx, "", "") != ErrClosed {
		t.Fatal("closed router")
	}
}
