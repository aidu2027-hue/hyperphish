# Worker image for dynamic analysis. Run with:  docker run --rm --cap-add=SYS_ADMIN --security-opt seccomp=unconfined --memory=1g --pids-limit=300 -e HYPER_DYNAMIC=1 ...
# (namespaces need SYS_ADMIN; keep the host's cloud-metadata address unreachable from the container network)
FROM mcr.microsoft.com/playwright/python:v1.49.0-jammy
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt playwright
COPY . .
ENV HYPER_DYNAMIC=1
CMD ["python", "-m", "hyper"]
