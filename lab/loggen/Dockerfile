FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod *.go ./
RUN CGO_ENABLED=0 go build -o /loggen . && mkdir /state

FROM alpine:3.23
COPY --from=build /loggen /loggen
COPY --from=build --chown=65534:65534 /state /state
USER 65534:65534
ENTRYPOINT ["/loggen"]
