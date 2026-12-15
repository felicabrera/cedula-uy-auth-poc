.PHONY: build test vet simulate

build:
	go build -o cedula-auth ./cmd/cedula-auth

test:
	go test ./...

vet:
	go vet ./...

simulate: build
	./cedula-auth login --simulate
