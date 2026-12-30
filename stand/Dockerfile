FROM --platform=$BUILDPLATFORM golang@sha256:32e4116251cf38ec753a68834050bf4c973d3fd6678ffc02a0d932d1bcd4b0f3 AS tools

ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
COPY internal/wire/ internal/wire/
COPY stand/go.mod stand/go.sum stand/
WORKDIR /src/stand
COPY stand/cmd/wirediff/ cmd/wirediff/
RUN CGO_ENABLED=0 GOARCH=$TARGETARCH go build -trimpath -o /out/wirediff ./cmd/wirediff

FROM debian@sha256:3a39a0592364683e6bab97937b72cad5a8fa6dcbbee90edb3bb48c7f8e94f258

ENV DEBIAN_FRONTEND=noninteractive

ARG SNAPSHOT=20260821T000000Z
ARG CHROME_VERSION=159.0.8154.112
ARG CHROME_SHA256=41145cd1d7b45a1e6138cb5dd57af3ceadd500693c011638c9befc8be8cede84

ADD https://dl.google.com/linux/chrome/deb/pool/main/g/google-chrome-stable/google-chrome-stable_${CHROME_VERSION}-1_amd64.deb /tmp/chrome.deb

RUN set -eux; \
    echo "$CHROME_SHA256  /tmp/chrome.deb" | sha256sum -c -; \
    printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/%s/ trixie main\n' "$SNAPSHOT" > /etc/apt/sources.list; \
    printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/%s/ trixie-security main\n' "$SNAPSHOT" >> /etc/apt/sources.list; \
    rm -f /etc/apt/sources.list.d/*; \
    apt-get -o Acquire::Check-Valid-Until=false update; \
    apt-get install -y --no-install-recommends \
        /tmp/chrome.deb \
        tigervnc-standalone-server websockify novnc matchbox-window-manager xdotool \
        tcpdump tshark \
        iproute2 iptables \
        ca-certificates \
        fonts-liberation fonts-noto-color-emoji \
        procps jq; \
    rm -rf /var/lib/apt/lists/* /tmp/chrome.deb /etc/apt/sources.list.d/google-chrome.list; \
    google-chrome --version

COPY --from=tools /out/wirediff /usr/local/bin/wirediff
COPY stand/container/ /stand/
RUN chmod +x /stand/*.sh

CMD ["sleep", "infinity"]
