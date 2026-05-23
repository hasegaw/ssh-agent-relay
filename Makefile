BINARY_NAME ?= ssh-agent-relay

.PHONY: build clean run install uninstall status test lint

build: test
	go build -o $(BINARY_NAME) .

clean:
	rm -f $(BINARY_NAME)

run: build
	./$(BINARY_NAME)

test:
	go test ./...

lint:
	golangci-lint run
