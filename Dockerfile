FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY go.su[m] ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -o /grayloki ./cmd/grayloki

FROM alpine:3.23
COPY --from=build /grayloki /grayloki
USER 65534:65534
ENTRYPOINT ["/grayloki"]
