// Share only synthetic peer helpers with external integration tests.
// None of these symbols are compiled into the library.
package channel

import "time"

var (
	MeetingPair   = meetingPair
	MeetingAt     = meetingAt
	Devices       = devices
	Get           = get
	Plan          = plan
	RemoteCircuit = remoteCircuit
	MakeKey       = makeKey
	Pub           = pub
)

const (
	ChatPort  = chatPort
	BlockPort = blockPort
)

func (c *Circuit) TestOnion() [32]byte {
	return c.onion
}
func (c *Circuit) SetTestDeadline(deadline time.Time) {
	c.validUntil = deadline
}
