# PYRE testbed app: Express on Alpine (apk + npm, musl libc). Lab-only.
FROM alpine:3.20

RUN apk add --no-cache nodejs npm \
    && adduser -D -u 10001 -h /app app

WORKDIR /app
COPY package.json /app/package.json
RUN npm install --omit=dev --no-audit --no-fund --no-update-notifier

COPY server.js /app/server.js

# Declared after the dependencies so both variants share the cached layers above.
ARG PYRE_VARIANT=vulnerable
ENV PYRE_VARIANT=${PYRE_VARIANT} \
    NODE_ENV=production

USER app
CMD ["node", "server.js"]
