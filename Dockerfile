# HyperPhish (Hyper Phishing Detection) — production container (Render free web service: 512 MB RAM)
FROM python:3.12-slim
RUN useradd -m -u 1000 user
WORKDIR /app
COPY requirements-deploy.txt .
RUN pip install --no-cache-dir -r requirements-deploy.txt
COPY --chown=user . .
USER user
ENV HOME=/home/user HYPER_PUBLIC=1 PYTHONUNBUFFERED=1
EXPOSE 10000
CMD ["sh", "-c", "gunicorn -w 1 --threads 6 -t 180 --graceful-timeout 25 -b 0.0.0.0:${PORT:-10000} app:app"]
