FROM --platform=$BUILDPLATFORM ghcr.io/immich-app/immich-server:v4.0.1@sha256:f77527b0defb6cb2a031913d654664096258383d80888cae77c15661b9593907 AS immich
WORKDIR /usr/src/app/server
COPY prepare.mjs ./prepare.mjs
RUN node ./prepare.mjs /build/immich-data

FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /immich-mock .

FROM scratch
COPY --from=build /immich-mock /immich-mock
COPY --from=immich /build/www/ /srv/www/
COPY --from=immich /build/immich-data/manifest.json /srv/data/manifest.json
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/immich-mock"]
