SUBDIRS =		openbsd-compat mk contrib

EXTRA_DIST =		CHANGES.md \
			LICENSE \
			bootstrap \
			etc/README.md \
			etc/aliases \
			regress

ACLOCAL_AMFLAGS =	-I m4

regress:
	cd mk/regress && $(MAKE) $(AM_MAKEFLAGS) regress

.PHONY: regress
