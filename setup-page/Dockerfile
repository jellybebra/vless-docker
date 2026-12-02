FROM golang:1.26-alpine AS build
WORKDIR /src
COPY main.go page.html ./
COPY icons/ icons/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /setup main.go

FROM scratch
COPY --from=build /setup /setup
ENTRYPOINT ["/setup"]
