# Container image.
#
# Note what this does NOT do: it does not run as root, it does not bundle a
# config, and it does not expose the gateway outside the container. The gateway
# refuses a non-loopback bind, so reaching it from the host means an explicit
# `docker run -p 127.0.0.1:7717:7717` plus a reverse proxy that does its own
# authentication. That friction is intentional.

FROM node:22-bookworm-slim AS build
WORKDIR /build
COPY package.json package-lock.json* ./
RUN npm ci --omit=dev --ignore-scripts || npm install --omit=dev --ignore-scripts
COPY . .
RUN npm rebuild better-sqlite3 && npx tsc --noEmit

FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends tini ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Unprivileged user. The agent's blast radius should never include the container.
RUN useradd --create-home --shell /usr/sbin/nologin praxis
USER praxis
WORKDIR /home/praxis/app

COPY --from=build --chown=praxis:praxis /build /home/praxis/app
RUN mkdir -p /home/praxis/.praxis && chmod 700 /home/praxis/.praxis

ENV PRAXIS_CONFIG=/home/praxis/.praxis/praxis.yaml
VOLUME ["/home/praxis/.praxis"]
EXPOSE 7717

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:7717/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

# tini reaps zombies and forwards SIGTERM so the drain path actually runs.
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["node", "bin/praxis.mjs", "start", "--foreground"]
