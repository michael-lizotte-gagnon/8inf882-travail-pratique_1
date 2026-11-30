FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git golang-go nodejs npm python3 python3-pip python3-venv \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /usr/src/app
COPY . .

ENV VIRTUAL_ENV=/opt/caldera-venv
ENV PATH="${VIRTUAL_ENV}/bin:${PATH}"
RUN python3 -m venv "$VIRTUAL_ENV" \
    && pip install --no-cache-dir "setuptools<81" -r requirements.txt \
    && cd plugins/sandcat/gocat \
    && go mod download \
    && GOOS=linux go build -o ../payloads/sandcat.go-linux -ldflags="-s -w" sandcat.go \
    && cd ../../magma \
    && npm install \
    && npm run build

EXPOSE 8888
STOPSIGNAL SIGINT
