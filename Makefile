.PHONY: build test lint generate clean

BINARY_NAME ?= pqcscan
VERSION ?= dev
LDFLAGS := -X main.version=$(VERSION)

build:
	go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY_NAME) ./cmd/pqcscan/

test:
	go test ./...

lint:
	golangci-lint run ./...

generate:
	go generate ./...

clean:
	rm -rf bin/
	go clean ./...

.PHONY: all
all: clean generate build test
