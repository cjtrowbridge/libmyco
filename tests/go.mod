module example.org/myco-tests

go 1.24.0

toolchain go1.26.12

require github.com/cjtrowbridge/libmyco v0.0.0

require (
	golang.org/x/crypto v0.48.0 // indirect
	golang.org/x/sys v0.41.0 // indirect
)

replace github.com/cjtrowbridge/libmyco => ..
