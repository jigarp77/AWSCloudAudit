FROM python:3.11-slim

LABEL maintainer="Crescix <hello@crescix.com>"
LABEL description="CloudAudit Pro — Enterprise AWS Multi-Account Audit Tool"
LABEL version="1.0.0"

# System dependencies for WeasyPrint (PDF generation)
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpango-1.0-0 \
    libpangoft2-1.0-0 \
    libgdk-pixbuf2.0-0 \
    libffi-dev \
    shared-mime-info \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python dependencies first (layer caching)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy source
COPY . .
RUN pip install --no-cache-dir -e .

# Runtime directories
RUN mkdir -p /app/output /app/runs

# Non-root user
RUN useradd -m -u 1000 cloudaudit && \
    chown -R cloudaudit:cloudaudit /app
USER cloudaudit

# Mount points for config and output
VOLUME ["/app/config", "/app/output", "/app/runs"]

ENTRYPOINT ["cloudaudit"]
CMD ["--help"]

# Usage examples:
# docker run --rm \
#   -v $(pwd)/config.yaml:/app/config.yaml \
#   -v $(pwd)/output:/app/output \
#   -e AWS_ACCESS_KEY_ID=xxx \
#   -e AWS_SECRET_ACCESS_KEY=xxx \
#   -e ANTHROPIC_API_KEY=xxx \
#   cloudaudit-pro scan
