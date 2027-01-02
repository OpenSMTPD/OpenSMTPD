FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      autoconf automake bison build-essential ca-certificates git libtool pkgconf \
      libdb-dev libevent-dev libpam0g-dev libssl-dev zlib1g-dev \
      libio-socket-ssl-perl libsocket6-perl \
    && rm -rf /var/lib/apt/lists/*

# smtpd's two users, and "build", which the regress suite delivers to
RUN mkdir -p /var/empty /var/mail /etc/mail \
    && install -d -m 711 /var/spool/smtpd \
    && for u in _smtpd _smtpq build; do \
         useradd --home-dir /var/empty --no-create-home --shell /bin/false $u || exit 1; \
       done

# scanner contract: the checkout lives inside the image, at /src
COPY . /src
WORKDIR /src

RUN ./bootstrap \
    && ./configure \
         CFLAGS="-g -O2 -fno-omit-frame-pointer" \
         --with-gnu-ld \
         --sysconfdir=/etc/mail \
         --with-path-empty=/var/empty \
         --with-auth-pam \
         --with-table-db \
    && make -j"$(nproc)" \
    && make install \
    && cp etc/aliases /etc/mail/aliases

# the regress suite drives the installed smtpd; a failing test must not fail the image
RUN make regress REGRESS_STRICT=yes || echo "WARNING: regress reported failures"
