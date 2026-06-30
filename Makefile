.PHONY: build test lint generate clean build-web serve-web

BINARY_NAME ?= pqcscan
VERSION ?= dev
LDFLAGS := -X main.version=$(VERSION)

build: build-web copy-web-assets bin/$(BINARY_NAME)

copy-web-assets: webui/dist/index.html
	rm -rf cmd/pqcscan/webui/dist
	cp -r webui/dist cmd/pqcscan/webui/dist

bin/%: | bin
	go build -ldflags "$(LDFLAGS)" -o $@ ./cmd/pqcscan/

build-web: webui/dist/index.html

webui/dist/index.html: webui/package.json
	cd webui && npm install && npm run build

serve-web: build-web
	cd webui && npm run dev

test:
	go test ./...

lint:
	golangci-lint run ./...

generate:
	go generate ./...

clean: clean-web
	rm -rf bin/
	go clean ./...

clean-web:
	rm -rf webui/dist/
	rm -rf webui/node_modules/

.PHONY: all
all: clean generate build test

bin/:
	mkdir -p $@
