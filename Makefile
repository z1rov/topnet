BIN := topnet
VERSION := 0.1.0

.PHONY: build install cap test clean dist

build:
	go build -trimpath -ldflags "-s -w" -o $(BIN) ./cmd/topnet

# static binaries for other Linux machines
dist:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/$(BIN)-linux-amd64 ./cmd/topnet
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o dist/$(BIN)-linux-arm64 ./cmd/topnet

install: build
	sudo install -m 0755 $(BIN) /usr/local/bin/$(BIN)

# let a normal user run it without sudo (raw sockets only)
cap: build
	sudo setcap cap_net_raw,cap_net_admin+ep ./$(BIN)

test:
	go test ./...

clean:
	rm -rf $(BIN) dist
