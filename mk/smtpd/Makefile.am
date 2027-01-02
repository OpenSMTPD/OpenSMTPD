# In OpenBSD, smtpd's files are installed this way:
#
# /etc/mail/smtpd.conf
# /usr/sbin/smtpd
#
#
# For OpenSMTPD portable, here's where files are installed:
# (assuming PREFIX=/usr/local)
#
# /usr/local/etc/smtpd.conf
# /usr/local/sbin/smtpd

include $(top_srcdir)/mk/pathnames

sbin_PROGRAMS=		smtpd

# Like on OpenBSD, each privsep process is its own binary, installed
# separately and exec'd by start_child().
pkglibexec_PROGRAMS=	smtpd-ca smtpd-control smtpd-dispatcher
pkglibexec_PROGRAMS+=	smtpd-lka smtpd-queue smtpd-scheduler

# libasr
LIBASR=
if NEED_LIBASR
LIBASR+=	$(top_srcdir)/openbsd-compat/event_asr_run.c
LIBASR+=	$(top_srcdir)/openbsd-compat/libasr/asr.c
LIBASR+=	$(top_srcdir)/openbsd-compat/libasr/asr_compat.c
LIBASR+=	$(top_srcdir)/openbsd-compat/libasr/asr_debug.c
LIBASR+=	$(top_srcdir)/openbsd-compat/libasr/asr_utils.c
LIBASR+=	$(top_srcdir)/openbsd-compat/libasr/getaddrinfo_async.c
LIBASR+=	$(top_srcdir)/openbsd-compat/libasr/gethostnamadr_async.c
LIBASR+=	$(top_srcdir)/openbsd-compat/libasr/getnameinfo_async.c
LIBASR+=	$(top_srcdir)/openbsd-compat/libasr/getnetnamadr_async.c
LIBASR+=	$(top_srcdir)/openbsd-compat/libasr/res_search_async.c
LIBASR+=	$(top_srcdir)/openbsd-compat/libasr/res_send_async.c
endif

# libtls
LIBTLS=		$(top_srcdir)/openbsd-compat/libtls/a_time_posix.c
LIBTLS+=	$(top_srcdir)/openbsd-compat/libtls/tls.c
LIBTLS+=	$(top_srcdir)/openbsd-compat/libtls/tls_client.c
LIBTLS+=	$(top_srcdir)/openbsd-compat/libtls/tls_bio_cb.c
LIBTLS+=	$(top_srcdir)/openbsd-compat/libtls/tls_config.c
LIBTLS+=	$(top_srcdir)/openbsd-compat/libtls/tls_conninfo.c
LIBTLS+=	$(top_srcdir)/openbsd-compat/libtls/tls_keypair.c
LIBTLS+=	$(top_srcdir)/openbsd-compat/libtls/tls_server.c
LIBTLS+=	$(top_srcdir)/openbsd-compat/libtls/tls_ocsp.c
LIBTLS+=	$(top_srcdir)/openbsd-compat/libtls/tls_peer.c
LIBTLS+=	$(top_srcdir)/openbsd-compat/libtls/tls_signer.c
LIBTLS+=	$(top_srcdir)/openbsd-compat/libtls/tls_util.c
LIBTLS+=	$(top_srcdir)/openbsd-compat/libtls/tls_verify.c
LIBTLS+=	$(top_srcdir)/openbsd-compat/libtls/by_mem.c
LIBTLS+=	$(top_srcdir)/openbsd-compat/libtls/openssl.c

# each binary only links the objects it needs
smtpd_SOURCES=			$(top_srcdir)/usr.sbin/smtpd/parent.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/config.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/crypto.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/dict.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/envelope.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/expand.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/iobuf.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/ioev.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/limit.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/log.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/mailaddr.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/mda_mbox.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/mda_unpriv.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/mda_variables.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/mproc.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/parse.y
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/smtpd.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/ssl.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/stat_backend.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/stat_ramstat.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/table.c
if HAVE_DB_API
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/table_db.c
endif
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/table_getpwnam.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/table_proc.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/table_static.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/to.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/tree.c
smtpd_SOURCES+=			$(top_srcdir)/usr.sbin/smtpd/util.c
smtpd_SOURCES+=			$(LIBTLS)

smtpd_ca_SOURCES=		$(top_srcdir)/usr.sbin/smtpd/ca.c
smtpd_ca_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/config.c
smtpd_ca_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/dict.c
smtpd_ca_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/envelope.c
smtpd_ca_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/expand.c
smtpd_ca_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/iobuf.c
smtpd_ca_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/ioev.c
smtpd_ca_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/limit.c
smtpd_ca_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/log.c
smtpd_ca_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/mailaddr.c
smtpd_ca_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/mproc.c
smtpd_ca_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/parse.y
smtpd_ca_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/smtpd.c
smtpd_ca_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/ssl.c
smtpd_ca_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/stat_backend.c
smtpd_ca_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/stat_ramstat.c
smtpd_ca_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/table.c
if HAVE_DB_API
smtpd_ca_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/table_db.c
endif
smtpd_ca_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/table_getpwnam.c
smtpd_ca_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/table_proc.c
smtpd_ca_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/table_static.c
smtpd_ca_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/to.c
smtpd_ca_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/util.c
smtpd_ca_SOURCES+=		$(LIBTLS)

smtpd_control_SOURCES=		$(top_srcdir)/usr.sbin/smtpd/control.c
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/config.c
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/dict.c
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/envelope.c
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/expand.c
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/iobuf.c
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/ioev.c
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/limit.c
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/log.c
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/mailaddr.c
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/mproc.c
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/parse.y
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/smtpd.c
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/ssl.c
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/stat_backend.c
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/stat_ramstat.c
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/table.c
if HAVE_DB_API
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/table_db.c
endif
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/table_getpwnam.c
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/table_proc.c
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/table_static.c
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/to.c
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/tree.c
smtpd_control_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/util.c
smtpd_control_SOURCES+=		$(LIBTLS)

smtpd_dispatcher_SOURCES=	$(top_srcdir)/usr.sbin/smtpd/dispatcher.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/ca_engine.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/config.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/dict.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/envelope.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/esc.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/expand.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/iobuf.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/ioev.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/limit.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/log.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/mailaddr.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/mda.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/mproc.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/mta.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/mta_session.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/parse.y
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/proxy.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/report_smtp.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/resolver.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/rfc5322.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/runq.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/smtp.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/smtp_session.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/smtpd.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/srs.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/ssl.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/stat_backend.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/stat_ramstat.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/table.c
if HAVE_DB_API
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/table_db.c
endif
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/table_getpwnam.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/table_proc.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/table_static.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/to.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/tree.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/util.c
smtpd_dispatcher_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/waitq.c
smtpd_dispatcher_SOURCES+=	$(LIBASR)
smtpd_dispatcher_SOURCES+=	$(LIBTLS)

smtpd_lka_SOURCES=		$(top_srcdir)/usr.sbin/smtpd/lka.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/aliases.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/config.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/dict.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/dns.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/envelope.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/expand.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/forward.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/iobuf.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/ioev.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/limit.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/lka_filter.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/lka_session.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/log.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/mailaddr.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/mproc.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/parse.y
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/resolver.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/ruleset.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/smtpd.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/srs.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/ssl.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/stat_backend.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/stat_ramstat.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/table.c
if HAVE_DB_API
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/table_db.c
endif
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/table_getpwnam.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/table_proc.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/table_static.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/to.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/tree.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/unpack_dns.c
smtpd_lka_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/util.c
smtpd_lka_SOURCES+=		$(LIBASR)
smtpd_lka_SOURCES+=		$(LIBTLS)

smtpd_queue_SOURCES=		$(top_srcdir)/usr.sbin/smtpd/queue.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/bounce.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/compress_backend.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/compress_gzip.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/config.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/crypto.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/dict.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/envelope.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/esc.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/expand.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/iobuf.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/ioev.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/limit.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/log.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/mailaddr.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/mproc.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/parse.y
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/queue_backend.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/queue_fs.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/queue_null.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/queue_proc.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/queue_ram.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/smtpd.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/ssl.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/stat_backend.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/stat_ramstat.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/table.c
if HAVE_DB_API
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/table_db.c
endif
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/table_getpwnam.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/table_proc.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/table_static.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/to.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/tree.c
smtpd_queue_SOURCES+=		$(top_srcdir)/usr.sbin/smtpd/util.c
smtpd_queue_SOURCES+=		$(LIBTLS)

smtpd_scheduler_SOURCES=	$(top_srcdir)/usr.sbin/smtpd/scheduler.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/config.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/dict.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/envelope.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/expand.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/iobuf.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/ioev.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/limit.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/log.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/mailaddr.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/mproc.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/parse.y
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/scheduler_backend.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/scheduler_null.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/scheduler_proc.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/scheduler_ramqueue.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/smtpd.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/ssl.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/stat_backend.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/stat_ramstat.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/table.c
if HAVE_DB_API
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/table_db.c
endif
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/table_getpwnam.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/table_proc.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/table_static.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/to.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/tree.c
smtpd_scheduler_SOURCES+=	$(top_srcdir)/usr.sbin/smtpd/util.c
smtpd_scheduler_SOURCES+=	$(LIBTLS)

AM_CPPFLAGS=		-DIO_TLS \
			-I$(top_srcdir)/usr.sbin/smtpd \
			-I$(top_srcdir)/openbsd-compat \
			-I$(top_srcdir)/openbsd-compat/libtls \
			-I$(srcdir) $(PATHS) @DEFS@

LDADD=			$(top_builddir)/openbsd-compat/libopenbsd-compat.a $(DB_LIB)

MANPAGES=		aliases.5.out forward.5.out smtpd.8.out	\
			smtpd.conf.5.out smtpd-filters.7.out \
			smtpd-tables.7.out table.5.out

MANPAGES_IN=		$(top_srcdir)/usr.sbin/smtpd/aliases.5
MANPAGES_IN+=		$(top_srcdir)/usr.sbin/smtpd/forward.5
MANPAGES_IN+=		$(top_srcdir)/usr.sbin/smtpd/smtpd.8
MANPAGES_IN+=		$(top_srcdir)/usr.sbin/smtpd/smtpd.conf.5
MANPAGES_IN+=		$(top_srcdir)/usr.sbin/smtpd/smtpd-filters.7
MANPAGES_IN+=		$(top_srcdir)/usr.sbin/smtpd/smtpd-tables.7
MANPAGES_IN+=		$(top_srcdir)/usr.sbin/smtpd/table.5

CONFIGFILES=		smtpd.conf.out
CONFIGFILES_IN=		$(top_srcdir)/usr.sbin/smtpd/smtpd.conf

EXTRA_DIST=		$(CONFIGFILES_IN) $(MANPAGES_IN)


EXTRA_DIST+=		$(top_srcdir)/usr.sbin/smtpd/rfc5322.h
EXTRA_DIST+=		$(top_srcdir)/usr.sbin/smtpd/unpack_dns.h
EXTRA_DIST+=		$(top_srcdir)/usr.sbin/smtpd/tree.h
EXTRA_DIST+=		$(top_srcdir)/usr.sbin/smtpd/smtp.h
EXTRA_DIST+=		$(top_srcdir)/usr.sbin/smtpd/smtpd.h
EXTRA_DIST+=		$(top_srcdir)/usr.sbin/smtpd/smtpd-api.h
EXTRA_DIST+=		$(top_srcdir)/usr.sbin/smtpd/smtpd-defines.h
EXTRA_DIST+=		$(top_srcdir)/usr.sbin/smtpd/ioev.h
EXTRA_DIST+=		$(top_srcdir)/usr.sbin/smtpd/iobuf.h
EXTRA_DIST+=		$(top_srcdir)/usr.sbin/smtpd/log.h
EXTRA_DIST+=		$(top_srcdir)/usr.sbin/smtpd/ssl.h
EXTRA_DIST+=		$(top_srcdir)/usr.sbin/smtpd/parser.h
EXTRA_DIST+=		$(top_srcdir)/usr.sbin/smtpd/dict.h

PATHSUBS=		-e 's|/etc/mail/|$(sysconfdir)/|g'			\
			-e 's|/var/run/smtpd.sock|$(sockdir)/smtpd.sock|g' \
			-e 's|/usr/local/libexec/smtpd/|$(pkglibexecdir)|g' \
			-e 's|_smtpd|$(SMTPD_USER)|g'

FIXPATHSCMD=		$(SED) $(PATHSUBS)

$(MANPAGES): $(MANPAGES_IN)
	manpage=$(top_srcdir)/usr.sbin/smtpd/`echo $@ | sed 's/\.out$$//'`; \
	if test "$(MANTYPE)" = "man"; then \
		$(FIXPATHSCMD) $${manpage} | $(AWK) -f $(srcdir)/../mdoc2man.awk > $@; \
	else \
		$(FIXPATHSCMD) $${manpage} > $@; \
	fi

$(CONFIGFILES): $(CONFIGFILES_IN)
	conffile=$(top_srcdir)/usr.sbin/smtpd/`echo $@ | sed 's/.out$$//'`; \
	$(CAT) $${conffile} > $@


# smtpd.conf
# newaliases makemap
install-exec-hook: $(CONFIGFILES) $(MANPAGES)
	for p in $(sbin_PROGRAMS); do \
		chmod 511 $(DESTDIR)$(sbindir)/$$p; \
	done
	for p in $(pkglibexec_PROGRAMS); do \
		chmod 511 $(DESTDIR)$(pkglibexecdir)/$$p; \
	done
	$(MKDIR_P) $(DESTDIR)$(sysconfdir)
	$(MKDIR_P) $(DESTDIR)$(bindir)
	$(MKDIR_P) $(DESTDIR)$(mandir)/$(mansubdir)5
	$(MKDIR_P) $(DESTDIR)$(mandir)/$(mansubdir)7
	$(MKDIR_P) $(DESTDIR)$(mandir)/$(mansubdir)8

	@if [ ! -f $(DESTDIR)$(sysconfdir)/smtpd.conf ]; then			\
		$(INSTALL) -m 644 smtpd.conf.out $(DESTDIR)$(sysconfdir)/smtpd.conf; \
	else									\
		echo "$(DESTDIR)$(sysconfdir)/smtpd.conf already exists, install will not overwrite"; \
	fi

	$(INSTALL) -m 644 aliases.5.out		$(DESTDIR)$(mandir)/$(mansubdir)5/aliases.5
	$(INSTALL) -m 644 forward.5.out		$(DESTDIR)$(mandir)/$(mansubdir)5/forward.5
	$(INSTALL) -m 644 table.5.out		$(DESTDIR)$(mandir)/$(mansubdir)5/table.5
	$(INSTALL) -m 644 smtpd.8.out		$(DESTDIR)$(mandir)/$(mansubdir)8/smtpd.8
	$(INSTALL) -m 644 smtpd.conf.5.out	$(DESTDIR)$(mandir)/$(mansubdir)5/smtpd.conf.5
	$(INSTALL) -m 644 smtpd-filters.7.out	$(DESTDIR)$(mandir)/$(mansubdir)7/smtpd-filters.7
	$(INSTALL) -m 644 smtpd-tables.7.out	$(DESTDIR)$(mandir)/$(mansubdir)7/smtpd-tables.7
	rm	aliases.5.out forward.5.out table.5.out \
		smtpd.8.out smtpd.conf.5.out smtpd-filters.7.out smtpd-tables.7.out smtpd.conf.out

uninstall-hook:
# XXX to make "make distcheck" happy we need to rm smtpd.conf
	rm -f	$(DESTDIR)$(sysconfdir)/smtpd.conf				\
		$(DESTDIR)$(mandir)/$(mansubdir)5/aliases.5			\
		$(DESTDIR)$(mandir)/$(mansubdir)5/forward.5			\
		$(DESTDIR)$(mandir)/$(mansubdir)5/table.5			\
		$(DESTDIR)$(mandir)/$(mansubdir)5/smtpd.conf.5			\
		$(DESTDIR)$(mandir)/$(mansubdir)8/smtpd.8			\
		$(DESTDIR)$(mandir)/$(mansubdir)7/smtpd-filters.7		\
		$(DESTDIR)$(mandir)/$(mansubdir)7/smtpd-tables.7
	rmdir	$(DESTDIR)$(mandir)/$(mansubdir)5 \
		$(DESTDIR)$(mandir)/$(mansubdir)7 \
		$(DESTDIR)$(mandir)/$(mansubdir)8 2> /dev/null || true
