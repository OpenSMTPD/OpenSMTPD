# Run the smtpd regress suite in regress/usr.sbin/smtpd, like its BSD
# Makefile does on OpenBSD.  The tests exercise the *installed* smtpd,
# so run "make install" first.
#
# Requirements:
#  - root, or SUDO set to sudo(8)/doas(1);
#  - the perl modules Socket6, IO::Socket::IP and IO::Socket::SSL;
#  - a "build" user, which the tests deliver to (OpenBSD has one in base);
#  - no other smtpd running.
#
# Missing requirements make the whole suite print SKIPPED and succeed,
# unless REGRESS_STRICT is set, in which case it fails instead (for CI).
# args-table-db.pl is skipped unless built with --with-table-db.

REGRESS_DIR=	$(top_srcdir)/regress/usr.sbin/smtpd

PERL=		perl
SMTPD=		$(sbindir)/smtpd
SMTPCTL=	$(sbindir)/smtpctl
SUDO=
REGRESS_STRICT=

if HAVE_DB_API
REGRESS_SKIP=
else
REGRESS_SKIP=	args-table-db.pl
endif

CLEANFILES=	*.log smtpd.conf aliases-test.txt vusers-db vusers-file.txt

regress:
	@if [ -n "$(REGRESS_STRICT)" ]; then skipexit=1; else skipexit=0; fi; \
	missing=`$(PERL) -Mstrict -Mwarnings -e ' \
	    eval { require Socket6 } or print $$@; \
	    eval { require IO::Socket::IP } or print $$@; \
	    eval { require IO::Socket::SSL } or print $$@; \
	'`; \
	if [ -n "$$missing" ]; then \
		echo "$$missing"; \
		echo "install the perl modules Socket6, IO::Socket::IP and IO::Socket::SSL"; \
		echo SKIPPED; \
		exit $$skipexit; \
	fi; \
	if ! id build >/dev/null 2>&1; then \
		echo 'the tests deliver to the user "build", which does not exist'; \
		echo SKIPPED; \
		exit $$skipexit; \
	fi; \
	if [ "`id -u`" -ne 0 ] && [ -z "$(SUDO)" ]; then \
		echo "smtpd needs root: run as root or set SUDO"; \
		exit 1; \
	fi; \
	rm -rf bin && mkdir bin && ln -s $(SMTPCTL) bin/makemap; \
	dir=`cd $(REGRESS_DIR) && pwd`; fail=0; \
	for test in $$dir/args-*.pl; do \
		name=`basename $$test`; \
		case " $(REGRESS_SKIP) " in \
		*" $$name "*) echo "run-$$name: SKIPPED"; continue;; \
		esac; \
		echo "==== run-$$name ===="; \
		if PATH="`pwd`/bin:$$PATH" SUDO="$(SUDO)" SMTPD="$(SMTPD)" \
		    CURDIR="$$dir" $(PERL) -I"$$dir" "$$dir/smtpd.pl" "$$test"; \
		then \
			echo "run-$$name: OK"; \
		else \
			echo "run-$$name: FAILED"; \
			fail=1; \
		fi; \
	done; \
	exit $$fail

clean-local:
	rm -rf bin

.PHONY: regress
