# Tox relay withdrawal and cold discovery

M09c / DSC-004. TestDSC004ToxWithdrawal used two approved identities
and two synthetic onion paths to the same service per exchange.
After one acknowledged text the starter closed and its directory became
unavailable. A different /peers listing advertised a replacement service
and relay key. With these manually provisioned fixtures the reverse text
succeeded. Reloading the first identity rotated its DHT key. Missing and
permanent keys failed locally, the stale route failed registration, and
independent provision of the fresh key restored a third delivery.

The missing step is authenticated discovery of current routing keys.
This measures known contacts only. No automatic onboarding, operator
independence, external interoperability or live Tor result is claimed.

Bootstrap 20270101T011935.272704Z passed including socket denial, race
checks, 4361/4401 statements (99.09%) and the 6,270,029 byte consumer
against 1,821,735 empty. Two additional focused race runs and the local
minimum Go suite passed.
