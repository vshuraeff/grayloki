FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -o /sniffer .

FROM alpine:3.23
COPY --from=build /sniffer /sniffer
ENTRYPOINT ["/sniffer"]
