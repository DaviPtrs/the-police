# Base images are pinned by digest, so a moved tag cannot change what gets built.
FROM golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# The command under cmd/ to build: operator or chatter.
ARG CMD=operator
RUN CGO_ENABLED=0 go build -o /out/app ./cmd/${CMD}

# No shell or package manager. The base image already runs as UID 65532; USER states it for readers
# and scanners.
FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/app /app
USER 65532:65532
ENTRYPOINT ["/app"]
