module example.org/myco-tests

go 1.24.0

toolchain go1.26.12

require github.com/cjtrowbridge/libmyco v0.0.0

require filippo.io/edwards25519 v1.2.0 // indirect

require (
	golang.org/x/crypto v0.48.0
	golang.org/x/sys v0.41.0 // indirect
)

replace github.com/cjtrowbridge/libmyco => ..
