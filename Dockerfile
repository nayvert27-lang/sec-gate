# syntax=docker/dockerfile:1

# Зафиксированные версии инструментов (переопределяются через --build-arg).
ARG TRIVY_VERSION=0.58.1

# ---- источник бинарного файла trivy ---------------------------------------
FROM aquasec/trivy:${TRIVY_VERSION} AS trivy

# ---- сборка sec-gate ------------------------------------------------------
FROM golang:1.24-alpine AS builder
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X github.com/nayvert27-lang/sec-gate/cmd.Version=${VERSION}" \
      -o /out/sec-gate .
# gosec используется только целью "full" ниже.
ARG GOSEC_VERSION=v2.21.4
RUN CGO_ENABLED=0 GOBIN=/out go install github.com/securego/gosec/v2/cmd/gosec@${GOSEC_VERSION}

# ---- общая рабочая база: sec-gate + trivy, без root -----------------------
FROM alpine:3.20 AS base
RUN apk add --no-cache ca-certificates \
 && adduser -D -u 10001 -h /home/secgate secgate \
 && mkdir -p /workspace /home/secgate/.cache \
 && chown -R secgate:secgate /workspace /home/secgate
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=builder /out/sec-gate /usr/local/bin/sec-gate
ENV TRIVY_CACHE_DIR=/home/secgate/.cache/trivy \
    TRIVY_NO_PROGRESS=true
WORKDIR /workspace
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/sec-gate"]
CMD ["--help"]

# ---- full: добавляет gosec и тулчейн Go, нужный gosec для загрузки пакетов -
# Сборка: docker build --target full -t sec-gate:full .
FROM base AS full
USER root
COPY --from=builder /usr/local/go /usr/local/go
COPY --from=builder /out/gosec /usr/local/bin/gosec
ENV PATH=/usr/local/go/bin:$PATH \
    GOPATH=/home/secgate/go \
    GOCACHE=/home/secgate/.cache/go-build \
    GOFLAGS=-buildvcs=false
USER 10001:10001

# ---- цель по умолчанию: лёгкий образ (gosec пропускается с предупреждением) -
FROM base AS final
