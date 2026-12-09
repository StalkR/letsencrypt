GOARCH ?= $(shell go env GOARCH)

all:
	CGO_ENABLED=0 GOOS=linux GOARCH=$(GOARCH) go build -ldflags="-s -w"

install:
	mkdir -p $(DESTDIR)/usr/bin
	cp letsencrypt $(DESTDIR)/usr/bin
	chmod 755 $(DESTDIR)/usr/bin/letsencrypt

clean:  
	rm -f letsencrypt
