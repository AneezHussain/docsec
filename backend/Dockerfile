# syntax=docker/dockerfile:1

# 1. Update to Go 1.25 to match your go.mod
FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS builder
WORKDIR /app

# Install git and certs (needed for go mod download)
RUN apk add --no-cache git ca-certificates

COPY go.mod go.sum ./
RUN go mod download

COPY . .

# 2. Use ARG to make the build cross-platform compatible
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -o backend ./main.go

FROM alpine:3.20
WORKDIR /app

# 3. Add curl, install Trivy and dependencies
RUN apk add --no-cache ca-certificates tzdata curl \
    && mkdir -p /data/manual-reports \
    && curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin

COPY --from=builder /app/backend /app/backend


EXPOSE 8081
ENV BACKEND_ADDR=:8081
ENV TRIVY_SERVER=http://trivy:8080
ENV MANUAL_REPORTS_DIR=/data/manual-reports
ENV SCAN_INTERVAL=1h

# Ensure the binary is executable
RUN chmod +x /app/backend

CMD ["/app/backend"]