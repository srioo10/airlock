CFLAGS ?= -O2 -g -Wall -Wextra -Wno-missing-field-initializers -std=gnu11
KERNEL ?= /lib/modules/$(shell uname -r)/vmlinuz

all: build/vmm build/root.img

build/vmm: vmm.c | build
	$(CC) $(CFLAGS) -o $@ $<
build/root.img: guest/init.py guest/internet.py guest/look.py guest/push.py guest/push.sh habits.py mkroot.sh | build
	./mkroot.sh $@
build:
	mkdir -p build
test: all
	/usr/bin/python3 -m unittest discover -s tests -v
install: all
	mkdir -p ~/.local/bin
	ln -sf $(CURDIR)/airlock.py ~/.local/bin/airlock
clean:
	rm -rf build
.PHONY: all test install clean
