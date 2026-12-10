# PYRE testbed app: a static Go binary on scratch (no shell, no package manager). Lab-only.
FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/testbed-app . \
    && mkdir -p /out/tmp && chmod 1777 /out/tmp

FROM scratch
COPY --from=build /out/testbed-app /testbed-app
# scratch has no /tmp; the mock write endpoint needs one the app user can write
# (COPY does not keep the 1777 mode, so the directory is given to the app user).
COPY --from=build --chown=10001:10001 /out/tmp /tmp

# Declared after the build so both variants share the cached layers above.
ARG PYRE_VARIANT=vulnerable
ENV PYRE_VARIANT=${PYRE_VARIANT}

USER 10001:10001
ENTRYPOINT ["/testbed-app"]
