# Stage 1: Build stage - install Python dependencies
FROM python:3.11-slim AS builder

WORKDIR /build

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements and install dependencies to user site-packages
COPY wrapper/requirements.txt .
RUN pip install --no-cache-dir --user -r requirements.txt

# Stage 2: Runtime image
FROM python:3.11-slim

# Install runtime system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user
RUN groupadd -r scanner && useradd -r -g scanner -m -d /app scanner

# Copy Python dependencies from builder
COPY --from=builder /root/.local /home/scanner/.local
ENV PATH=/home/scanner/.local/bin:$PATH \
    PIP_NO_CACHE_DIR=1

# Copy sqlmap (from local vendor directory at project root)
COPY sqlmap/ /opt/sqlmap/
ENV PYTHONPATH=/opt/sqlmap:$PYTHONPATH

# Copy wrapper application code
WORKDIR /app
COPY wrapper/ /app/wrapper/
COPY pyproject.toml /app/
COPY main.py /app/

# Create data directories with correct ownership
RUN mkdir -p /app/wrapper/data /app/wrapper/logs /app/wrapper/reports && \
    chown -R scanner:scanner /app

# Switch to non-root user
USER scanner

# Default entry point - CLI help
ENTRYPOINT ["python", "-m", "wrapper.src.cli.cli"]
CMD ["--help"]
