GO := $(shell command -v go || echo $$HOME/.local/go/bin/go)
BINARY := bin/pingwatch

.PHONY: build-web build-go build test run docker-build docker-up clean

build-web:
	cd web && npm run build

build-go:
	mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o $(BINARY) ./cmd/server

build: build-web build-go

test:
	$(GO) test -race -v ./...
	cd web && npm run typecheck && npm test

run: build
	DATA_DIR=$${DATA_DIR:-./data} LISTEN_ADDR=$${LISTEN_ADDR:-:8080} ./$(BINARY)

docker-build:
	docker build -t pingwatch:latest .

docker-up:
	docker compose up --build -d

clean:
	rm -rf bin web/dist
