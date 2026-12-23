FROM ubuntu:24.04

#
#  The compiler versions come from `.github/workflows/common_vars.yml`.
#  `docker-ci-images-refresh.yml` passes the versions as build arguments,
#  so the image installs the same release that `runner-prep` selects.  The
#  arguments have no default, so a build without the arguments fails on
#  the empty version in `clang-`.
#
ARG llvm_ver
ARG gcc_ver
ARG openssl_ver=3.0.2

ENV DEBIAN_FRONTEND=noninteractive

#
#  Add country-based mirrors for the Ubuntu base archive so apt tries
#  nearby mirrors before falling back to the primary.  Run before the
#  first apt-get update so every subsequent install benefits.
#
COPY scripts/ci/ubuntu-mirrors-setup.sh /tmp/ubuntu-mirrors-setup.sh
RUN bash /tmp/ubuntu-mirrors-setup.sh

#
#  Refresh APT lists and ensure up-to-date
#
RUN apt-get update && \
	apt-get dist-upgrade -y

#
#  Install packages needed by the build
#
RUN apt-get install -y --no-install-recommends \
	apt-transport-https \
	build-essential \
	ca-certificates \
	curl \
	devscripts \
	equivs \
	gawk \
	git \
	git-lfs \
	gnupg \
	jq \
	libasan6 \
	lsb-release \
	openssh-client \
	python3-pip \
	quilt \
	rsync \
	ruby-dev \
	wget

#
#  Ubuntu toolchain PPA (ppa:ubuntu-toolchain-r/test) is intentionally omitted.
#  gcc-14 and gcc-13 are both in Ubuntu 24.04 (Noble) universe, so the PPA adds
#  nothing for those versions.  gcc-15 is only in Ubuntu 25.04 (plucky) and has
#  not been backported; no public mirror of this PPA exists.  If gcc-15 support
#  is needed, bump the base image to 25.04 or build GCC from source.
#
#  If a future gcc_ver requires a version not yet in Noble, install
#  software-properties-common, then run:
#
#    add-apt-repository -y ppa:ubuntu-toolchain-r/test

#
#  Set up LLVM apt repo (authoritative source for Clang/LLVM releases)
#
RUN curl -fsSL https://apt.llvm.org/llvm-snapshot.gpg.key \
		| gpg --dearmor > /usr/share/keyrings/llvm.gpg && \
	RELEASE=$(lsb_release -cs) && \
	printf "Types: deb\nURIs: http://apt.llvm.org/${RELEASE}/\nSuites: llvm-toolchain-${RELEASE}-${llvm_ver}\nComponents: main\nSigned-By: /usr/share/keyrings/llvm.gpg\n" \
		> /etc/apt/sources.list.d/llvm.sources

#
#  Set up Network RADIUS repo
#
RUN mkdir -p /etc/apt/keyrings && \
	curl -sS -o /etc/apt/keyrings/networkradius.asc \
	https://packages.networkradius.com/pgp/packages%40networkradius.com

RUN DIST=$(lsb_release -is | tr '[:upper:]' '[:lower:]') && \
	RELEASE=$(lsb_release -cs) && \
	printf "Types: deb\nURIs: http://packages.networkradius.com/extras/${DIST}/${RELEASE}\nSuites: ${RELEASE}\nComponents: main\nSigned-By: /etc/apt/keyrings/networkradius.asc\n" \
		> /etc/apt/sources.list.d/networkradius-extras.sources

RUN apt-get update

#
#  Install some basics
#
#  sudo is to maintain compatibility with GitHub hosted runners
#
RUN apt-get install -y --no-install-recommends \
	git \
	git-lfs \
	sudo

#
#  Install FreeRADIUS build-dep packages
#  After NR repo so that we pick up newer libkqueue packages.
#
COPY freeradius-build-deps.deb /tmp/freeradius-build-deps.deb
COPY freeradius-build-deps-extra.deb /tmp/freeradius-build-deps-extra.deb
RUN apt-get install -y --no-install-recommends /tmp/freeradius-build-deps.deb && \
	apt-get --purge -y remove freeradius-build-deps && \
	apt-get install -y --no-install-recommends /tmp/freeradius-build-deps-extra.deb && \
	apt-get --purge -y remove freeradius-build-deps

RUN PIP_BREAK_SYSTEM_PACKAGES=1 pip3 install tacacs_plus

#
#  Install the redis cluster management script (create-cluster).
#
#  No package ships the script.  The script only exists in the redis source
#  repository, so a test run without this copy has to fetch the script from
#  GitHub, and a failed fetch fails the redis tests.
#
#  scripts/ci/redis-setup.sh looks here first, and only downloads when this
#  copy is missing.
#
#  The fetch names a commit, not the unstable branch.  The script passes the
#  server options that start each cluster node, and unstable adds options that
#  the packaged server does not know, which stops every node from starting.
#  redis/redis@b78a80bd1f added --cluster-bus-port-protected-mode on
#  2026-09-15 and broke the redis tests on Ubuntu 24.04, which packages
#  redis-server 7.0.15.  71f31da66f is the revision before that commit.
#
RUN curl -fsSL -o /usr/local/bin/redis-create-cluster \
	https://raw.githubusercontent.com/redis/redis/71f31da66f26f38f87dbc435779d3b53cbba8aec/utils/create-cluster/create-cluster && \
	chmod 0755 /usr/local/bin/redis-create-cluster

#
#  Build eapol_test and install eapol_test into /usr/local/bin.
#
#  eapol_test is the Extensible Authentication Protocol (EAP) client that the
#  EAP tests use to authenticate against the server.  No distribution packages
#  eapol_test.
#
#  When a test run finds no eapol_test, scripts/ci/eapol_test-build.sh clones
#  the hostap repository from git.w1.fi and compiles eapol_test.  The clone
#  and the compilation add several minutes to the run, and both fail whenever
#  git.w1.fi is unreachable.  The same script checks PATH before compiling and
#  uses any eapol_test already installed, so the eapol_test installed below
#  removes the clone and the compilation from every test run.
#
#  HOSTAPD_GIT_TAG below must match HOSTAPD_GIT_TAG in
#  .github/workflows/ci.yml, so that every runner tests the same version of
#  eapol_test.
#
COPY scripts/ci/eapol_test-build.sh /tmp/eapol_test-build/
COPY scripts/ci/eapol_test/ /tmp/eapol_test-build/eapol_test/
RUN apt-get install -y --no-install-recommends libnl-3-dev libnl-genl-3-dev && \
	FORCE_BUILD=1 HOSTAPD_GIT_TAG=hostap_2_12 /tmp/eapol_test-build/eapol_test-build.sh && \
	install -m 0755 /tmp/eapol_test-build/eapol_test/eapol_test /usr/local/bin/eapol_test && \
	rm -rf /tmp/eapol_test-build

#
#  Install Clang and GCC
#
RUN apt-get install -y --no-install-recommends \
	clang-${llvm_ver} \
	libclang-rt-${llvm_ver}-dev \
	llvm-${llvm_ver} \
	gcc-${gcc_ver} \
	libstdc++-${gcc_ver}-dev \
	gdb \
	lldb

#
#  Install Cassandra database
#
#./scripts/ci/cassandra-install.sh


#
#  Install OpenSSL
#
#RUN wget https://www.openssl.org/source/openssl-${openssl_ver}.tar.gz && \
#	tar xzf openssl-${openssl_ver}.tar.gz && \
#	cd openssl-${openssl_ver} && \
#	./Configure --prefix=/opt/openssl --openssldir=. --debug && \
#	make -j `nproc` && \
#	make install_sw


#
#  Download to APT cache but do not install
#
RUN apt-get install -yd --no-install-recommends \
	heimdal-dev \
	libpcre3-dev

#
#  openresty is not in the distro repos; rlm_rest's tests need it.
#
RUN curl -s https://openresty.org/package/pubkey.gpg -o /etc/apt/keyrings/openresty.asc && \
	RELEASE=$(lsb_release -sc) && \
	printf "Types: deb\nURIs: http://openresty.org/package/ubuntu\nSuites: ${RELEASE}\nComponents: main\nArchitectures: amd64\nSigned-By: /etc/apt/keyrings/openresty.asc\n" \
		> /etc/apt/sources.list.d/openresty.sources

#
#  Extra installs for the CI testing stage
#
RUN apt-get update

RUN echo "samba-common samba-common/workgroup string WORKGROUP" | debconf-set-selections && \
	echo "samba-common samba-common/dhcp boolean false" | debconf-set-selections && \
	echo "samba-common samba-common/do_debconf boolean true" | debconf-set-selections

RUN apt-get install -y --no-install-recommends \
	389-ds \
	apparmor-utils \
	dovecot-imapd \
	exim4 \
	ipcalc \
	iproute2 \
	iputils-ping \
	krb5-user \
	ldap-utils \
	libnginx-mod-http-lua \
	lua-cjson \
	mariadb-client \
	memcached \
	nginx \
	oathtool \
	openresty \
	postgresql-client \
	redis-server \
	redis-tools \
	samba \
	samba-ad-provision \
	samba-dsdb-modules \
	samba-vfs-modules \
	slapd \
	winbind \
	samba \
	samba-ad-provision \
	samba-dsdb-modules \
	samba-vfs-modules

#
#  Documentation toolchain.  documentation.yml used to install these per
#  job; they only change when this image is rebuilt.
#
RUN apt-get install -y --no-install-recommends \
	asciidoctor \
	doxygen \
	graphviz \
	nodejs \
	npm

RUN npm i -g @antora/cli@3.1 @antora/site-generator@3.1

#
#  Used by the scheduled fuzzing corpus push, which commits through the GitHub
#  API and so needs PyGithub.  The environment is built here rather than in the
#  job so the nightly run does not download the packages every time.
#
#  Both packages go in one pip run so pip settles on one consistent set of
#  versions.  Installed separately, PyGithub pulls a newer cryptography that
#  an already-present pyOpenSSL will not work with.
#  https://github.com/pyca/pyopenssl/issues/1143
#
RUN apt-get install -y --no-install-recommends python3-venv && \
	python3 -m venv /opt/corpus-venv && \
	/opt/corpus-venv/bin/pip install --no-cache-dir pyOpenSSL PyGithub

#
#  Pulled in as a transitive dependency but conflicts with the
#  libmemcached the tests build against.
#
RUN apt-get remove -y libhashkit2 || true

#
#  Trust any workspace path. The job container runs as root but the
#  bind-mounted runner workspace is owned by the runner user; without
#  this, git refuses with "dubious ownership" the moment a Makefile
#  runs `git rev-parse`. system-level so it applies to every shell.
#
RUN git config --system --add safe.directory '*'

#
#  Additional improvements
#  - install eapol_test
#  - install openssl 3.0 (needs CI update to enable/disable)
#
