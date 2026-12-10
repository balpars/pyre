# Recipe "vite-app": the smallest Vite project, served by Vite's own dev server (where the
# `server.fs` checks live), built for CVE targets. PYRE_VERSION is the `vite` version, chosen
# from the CVE's affected ranges and the npm registry (target_select), never by hand. The project
# root is /app: a file outside it (PYRE's canary) is what `server.fs` must refuse.
FROM node:22.21.1-bookworm-slim
ARG PYRE_VERSION
ARG PYRE_VARIANT
WORKDIR /app
COPY package.json index.html main.js ./
RUN test -n "$PYRE_VERSION" \
 && npm install --no-audit --no-fund --save-exact "vite@${PYRE_VERSION}" \
 && npm cache clean --force
EXPOSE 5173
CMD ["node", "node_modules/vite/bin/vite.js", "--host", "0.0.0.0", "--port", "5173", "--strictPort"]
