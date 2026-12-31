FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS build
WORKDIR /src
COPY relay.go relay_test.go ./
RUN GO111MODULE=off go test && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -o /out/send relay.go
FROM scratch
COPY --from=build /out/send /send
