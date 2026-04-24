# ---- Stage 1: build the React frontend ------------------------------------
FROM node:22-alpine AS web
WORKDIR /app/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# ---- Stage 2: install Python deps with uv ---------------------------------
FROM python:3.13-slim AS py-builder
ENV UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1 UV_PROJECT_ENVIRONMENT=/opt/venv
RUN pip install --no-cache-dir uv==0.11.7
WORKDIR /build
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-install-project --all-extras
COPY src ./src
COPY evals ./evals
COPY data ./data
RUN uv sync --frozen --all-extras

# ---- Stage 3: runtime image -----------------------------------------------
FROM python:3.13-slim AS runtime
ENV PYTHONUNBUFFERED=1 PATH="/opt/venv/bin:$PATH"
WORKDIR /app

RUN groupadd --system sigforge && useradd --system --gid sigforge --home /app sigforge

COPY --from=py-builder /opt/venv /opt/venv
COPY --from=py-builder /build/src ./src
COPY --from=py-builder /build/evals ./evals
COPY --from=py-builder /build/data ./data
COPY --from=web /app/web/dist ./web/dist

RUN mkdir -p /app/data && chown -R sigforge:sigforge /app
USER sigforge

EXPOSE 8000
CMD ["uvicorn", "sigforge.api.app:app", "--host", "0.0.0.0", "--port", "8000"]
