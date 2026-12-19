FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*
RUN npm install -g @codepulse-oss/cli@3.4.2
COPY pipe.sh /pipe.sh
RUN chmod +x /pipe.sh && useradd -r -m -s /bin/sh codepulse && chown -R codepulse:codepulse /pipe.sh
USER codepulse
ENTRYPOINT ["/pipe.sh"]
