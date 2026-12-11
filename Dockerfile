# Use the official Python image as a base
FROM python:3.13-slim

# Set essential environment variables
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

# Create a non-root user for better security
RUN adduser --disabled-password --gecos '' appuser

# Set the working directory, owned by the app user (it creates logs/ there)
WORKDIR /app
RUN chown appuser:appuser /app

# Copy requirements file
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code (excluding files in .dockerignore), owned by the app
# user as it lands: a separate chown -R would store every file a second time.
COPY --chown=appuser:appuser . .

# Switch to non-root user
USER appuser

# Command to run the application
# Use Gunicorn with Uvicorn workers, optimized for LLM workloads
# - timeout=1800: Increase worker timeout to 30 minutes for complex analysis
# - graceful-timeout=570: on SIGTERM, let in-flight runs finish for up to 570 s
#   (gunicorn's default is 30 s; k8s gives the pod 600 s)
# - keep-alive=300: Keep connections alive for 5 minutes
# - workers=1: Single worker to prevent state conflicts
# - max-requests/max-requests-jitter: Optionally restart workers after N requests to prevent memory leaks
# - preload: Preload application for better performance
CMD ["sh", "-c", "gunicorn -k uvicorn.workers.UvicornWorker app.main:app --bind 0.0.0.0:8000 --timeout ${GUNICORN_TIMEOUT:-1800} --graceful-timeout ${GUNICORN_GRACEFUL_TIMEOUT:-570} --keep-alive 300 --workers ${GUNICORN_WORKERS:-1} --max-requests ${GUNICORN_MAX_REQUESTS:-100} --max-requests-jitter ${GUNICORN_MAX_REQUESTS_JITTER:-20} --preload"]