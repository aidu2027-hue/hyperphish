# Sandbox worker image (the container/VM is the outer containment; Chromium runs with --no-sandbox only because SANDBOX_EXTERNAL_CONTAINMENT=1 is set here).
# (namespaces need SYS_ADMIN; keep the host's cloud-metadata address unreachable from the container network)
FROM mcr.microsoft.com/playwright/python:v1.49.0-jammy
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt playwright
COPY . .
ENV HYPER_DYNAMIC=1 SANDBOX_EXTERNAL_CONTAINMENT=1
CMD ["python", "-m", "hyper.sandbox.service", "--port", "8099"]
