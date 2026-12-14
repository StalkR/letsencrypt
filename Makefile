GOOS ?= linux
GOARCH ?= $(shell go env GOARCH)

.PHONY: all install clean

all:
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) go build -trimpath -ldflags="-s -w"

install:
	mkdir -p $(DESTDIR)/usr/bin
	cp letsencrypt $(DESTDIR)/usr/bin
	chmod 755 $(DESTDIR)/usr/bin/letsencrypt

clean:
	rm -f letsencrypt
