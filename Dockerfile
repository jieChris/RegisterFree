FROM mcr.microsoft.com/playwright:v1.59.1-noble

ARG PPLUS_VERSION=1.0.0
ARG PPLUS_REVISION=unknown
ARG PPLUS_BUILD_DATE=unknown

WORKDIR /app

ENV NODE_ENV=production \
    PORT=3000 \
    PPLUS_VERSION=${PPLUS_VERSION} \
    PPLUS_REVISION=${PPLUS_REVISION} \
    PPLUS_BUILD_DATE=${PPLUS_BUILD_DATE} \
    HEADFUL=0 \
    CHROMIUM_CHANNEL= \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    PYTHON=/opt/pplus-venv/bin/python \
    PYTHONUTF8=1 \
    PYTHONIOENCODING=utf-8 \
    LANG=C.UTF-8 \
    HTTP_REGISTER_TOOL_ROOT=/opt/http_auth_tool

LABEL org.opencontainers.image.source="https://github.com/YF9436/pplus-project" \
      org.opencontainers.image.version="${PPLUS_VERSION}" \
      org.opencontainers.image.revision="${PPLUS_REVISION}" \
      org.opencontainers.image.created="${PPLUS_BUILD_DATE}"

USER root

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        python3 \
        python3-pip \
        python3-venv \
        docker.io \
        docker-compose-v2 \
        tini \
    && rm -rf /var/lib/apt/lists/*

COPY package.json package-lock.json ./
COPY requirements-docker.txt ./

RUN npm ci --omit=dev \
    && npm cache clean --force \
    && python3 -m venv /opt/pplus-venv \
    && /opt/pplus-venv/bin/pip install --no-cache-dir --upgrade pip setuptools wheel \
    && /opt/pplus-venv/bin/pip install --no-cache-dir -r requirements-docker.txt

COPY . .

RUN mkdir -p \
        /app/product_files/sub2api \
        /app/product_files/cpa \
        /app/product_files/session \
        /app/logs/http_register/state \
        /app/logs/http_register/trace \
        /app/logs/http_register/result \
        /app/debug_screenshots \
        /opt/http_auth_tool \
    && if [ -d /app/docker/http_auth_tool/_toolcore ]; then cp -a /app/docker/http_auth_tool/_toolcore /opt/http_auth_tool/_toolcore; fi \
    && chmod +x /app/docker/entrypoint.sh

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=45s --retries=3 \
    CMD node -e "const http=require('http');const port=process.env.PORT||3000;const req=http.get({host:'127.0.0.1',port,path:'/healthz',timeout:4000},res=>process.exit(res.statusCode===200?0:1));req.on('error',()=>process.exit(1));req.on('timeout',()=>{req.destroy();process.exit(1);});"

ENTRYPOINT ["tini", "--", "/app/docker/entrypoint.sh"]
CMD ["node", "server.js"]
