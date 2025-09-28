# METALFORGE AI Docker Image
# Production-ready containerized deployment

FROM python:3.11-slim

# Set metadata
LABEL maintainer="3xoa <contact@metalforge.ai>"
LABEL description="METALFORGE AI - Autonomous PHP Vulnerability Analysis Platform"
LABEL version="1.0.0"

# Set environment variables
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1
ENV METALFORGE_HOME=/app
ENV PATH="${METALFORGE_HOME}:${PATH}"

# Create non-root user
RUN groupadd -r metalforge && useradd -r -g metalforge metalforge

# Install system dependencies
RUN apt-get update && apt-get install -y \
    git \
    curl \
    wget \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR $METALFORGE_HOME

# Copy requirements first for better caching
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

# Install METALFORGE AI
RUN pip install -e .

# Create necessary directories
RUN mkdir -p /app/cache /app/workspace /app/outputs && \
    chown -R metalforge:metalforge /app

# Switch to non-root user
USER metalforge

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import metalforge; print('METALFORGE AI is healthy')" || exit 1

# Default command
CMD ["metalforge", "--help"]