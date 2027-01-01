# A smaller read-only XML service

M03b, M07c and M13 remain partial. WEB-002, NET-002 and RES-001 gained offline checks.

Under Linux amd64 Go 1.26.12 with CGO disabled, the same trimmed external consumer build at 775b6bc used 7,428,824 bytes and 205 dependency entries including main. With the restricted parser it uses 6,428,724 bytes and 182 entries. That saves 1,000,100 bytes (13.46%). The empty control remains 1,821,735 bytes. Go's HTTP package and its proxy implementation left the graph. The ordinary binary previously contained net.(*Dialer).DialContext, net.(*Resolver).lookupIP, net.socket, net/http.ProxyFromEnvironment and syscall.socket. All five text symbols disappeared. Their previous presence never demonstrated use. This comparison cannot exclude arbitrary network code.

TestWEB002DocumentRequests covers both versions, all four local targets, browser headers, duplicate lengths, malformed fields, extra data and exact header limits. TestNET002NoProxy uses a valid profile shape so the request method and fields determine rejection. The existing publication lookup still enforces authorization and exact snapshot identity. The service deliberately returns an empty 404 for rejected complete requests. No browser or live Tor trial ran.

Bootstrap 20270101T035127.759460Z passed, including socket controls, vet, races and 96/96 exports. Coverage reached 6,091/6,170 library statements and 6,473/6,579 combined. Focused races passed twice. Go 1.24 tests and consumer and the race consumer passed. Ten socket-filtered runs including launcher had a median of 300.95 ms and peak child RSS of 13,480 KiB. Timing varied and does not establish a speed improvement.
