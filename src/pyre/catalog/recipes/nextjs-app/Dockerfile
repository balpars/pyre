# Recipe "nextjs-app": the smallest Next.js App Router app with one Server Function, built for
# CVE targets. PYRE_VERSION is the `next` version, chosen from the CVE's affected ranges and the npm
# registry (target_select), never by hand; React itself is pinned to a fixed release per `next`
# major (19 for 15/16, 18 for 12-14) so the variant's only difference is `next` (it bundles its
# own React Server Components runtime). /protected is behind middleware (CVE-2025-29927).
# Majors without a stable App Router use the same pages in older forms: 13 turns Server Functions
# on in next13.config.mjs, 12 builds pages-router/ (no Server Function there; root middleware.js
# needs 12.2 or later).
FROM node:22.21.1-bookworm-slim
ARG PYRE_VERSION
ARG PYRE_VARIANT
ENV NEXT_TELEMETRY_DISABLED=1 NODE_ENV=production
WORKDIR /app
COPY package.json next.config.mjs middleware.js ./
COPY app ./app
COPY next13.config.mjs /opt/pyre/
COPY pages-router /opt/pyre/pages-router
RUN test -n "$PYRE_VERSION" \
 && case "$PYRE_VERSION" in \
      12.*) R=18.2.0; rm -rf app middleware.js && cp -r /opt/pyre/pages-router/. . ;; \
      13.*) R=18.3.1; cp /opt/pyre/next13.config.mjs next.config.mjs ;; \
      14.*) R=18.3.1 ;; \
      *) R=19.2.1 ;; \
    esac \
 && rm -rf /opt/pyre \
 && npm install --no-audit --no-fund --save-exact \
      "next@${PYRE_VERSION}" "react@$R" "react-dom@$R" \
 && node node_modules/next/dist/bin/next build \
 && npm cache clean --force
EXPOSE 3000
CMD ["node", "node_modules/next/dist/bin/next", "start", "-p", "3000", "-H", "0.0.0.0"]
