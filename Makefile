CC ?= cc
PREFIX ?= $(HOME)/.local
BINDIR ?= $(PREFIX)/bin
CFLAGS ?= -O2 -g
CFLAGS += -std=c11 -Wall -Wextra -Wpedantic -Wformat=2 -fstack-protector-strong
XML_CFLAGS ?= $(shell pkg-config --cflags libxml-2.0)
XML_LIBS ?= $(shell pkg-config --libs libxml-2.0)
CPPFLAGS += -D_GNU_SOURCE -D_FORTIFY_SOURCE=2 $(XML_CFLAGS)
# ncurses may split terminfo into libtinfow, libtinfo or neither.
# Probe with the target compiler so cross builds use their own libraries.
TINFO_LIBS ?= $(shell for lib in -ltinfow -ltinfo; do \
    printf 'int main(void){return 0;}' | $(CC) $(LDFLAGS) -x c - -o /dev/null -lncursesw $$lib >/dev/null 2>&1 && { echo $$lib; break; }; \
    done)
LDLIBS += $(XML_LIBS) -lcrypto -lz -lnettle -lncursesw $(TINFO_LIBS)
ifeq ($(shell pkg-config --atleast-version=3.2 libcrypto && echo yes),)
CPPFLAGS += -DUSE_LIBARGON2
LDLIBS += -largon2
endif

objects = main.o common.o kdbx.o entries.o session.o desktop.o tui.o
pass: $(objects)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)
$(objects): pass.h
clean:
	rm -f pass $(objects)
test: pass
	python3 tests/test.py
install: pass
	install -d "$(DESTDIR)$(BINDIR)"
	install -m755 pass passmenu.sh passmenu-rofi.sh "$(DESTDIR)$(BINDIR)/"
	for f in passprompt passprompt-gtk passprompt-qt qr otp; do \
	  if test -f "$$f"; then install -m755 "$$f" "$(DESTDIR)$(BINDIR)/" || exit 1; fi; done
.PHONY: clean test install
