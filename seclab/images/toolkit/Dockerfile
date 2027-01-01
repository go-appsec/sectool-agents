# seclab vantage toolkit image. Vantage containers run this image so
# every role tests with the same tooling: curl/jq for shaped requests,
# playwright for browser automation, RE tools for binary work, and the
# in-box sectool CA trust plus proxy env injected at provision time.
#
# Build:  docker build -t seclab/toolkit:latest .
# Use:    labdef vantages.<name>.image: seclab/toolkit:latest
#
# The CA trust and proxy env are NOT baked: the controller injects the
# in-box sectool CA cert and proxy env at provision time, because the
# in-box addresses only exist once the lab is up.
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        wget \
        jq \
        git \
        python3 \
        python3-pip \
        openssl \
        file \
        strace \
        ltrace \
        gdb \
        xxd \
        netcat-openbsd \
        dnsutils \
        iputils-ping \
    && rm -rf /var/lib/apt/lists/*

# Playwright needs node; install the pinned version and the browser in one
# layer so rebuilds stay cheap.
RUN pip3 install --break-system-packages --no-cache-dir playwright==1.49.0 \
    && python3 -m playwright install --with-deps chromium

# Proxy env placeholders: the controller overrides these per container with
# the in-box sectool proxy address at provision time.
ENV SECLAB_TOOLKIT=1 \
    HTTP_PROXY="" \
    HTTPS_PROXY=""

WORKDIR /lab
CMD ["sleep", "infinity"]
