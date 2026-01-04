# Use a Python version that is compatible with Raspberry Pi OS (Debian)
FROM python:3.11-slim-bookworm

# Set the working directory
WORKDIR /opt/lan-blackbox

# Install system dependencies required for the collectors
# Using non-interactive to prevent prompts during build
RUN apt-get update && apt-get install -y --no-install-recommends \
    fping \
    tcpdump \
    tshark \
    rsyslog \
    sqlite3 \
    iproute2 \
    gcc \
    python3-dev \
    speedtest-cli \
    && rm -rf /var/lib/apt/lists/*

# Copy the application source code
COPY ./app ./app

# Install Python dependencies
# Using a requirements.txt file is a best practice, but for this project, installing directly is fine.
RUN pip install --no-cache-dir pyyaml fastapi uvicorn psutil schedule dnspython jinja2 manuf

# Set Python path
ENV PYTHONPATH=/opt/lan-blackbox

# Expose the new web server port
EXPOSE 8989
# Expose the syslog port
EXPOSE 5514/udp

# Command to run the application
CMD ["python3", "-m", "app.main"]
