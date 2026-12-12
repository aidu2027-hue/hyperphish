# Connecting the sandbox to the live site (the only manual step)
1. Run the worker on any Linux host/container platform that allows `--cap-add=SYS_ADMIN` (Fly.io machine, a small VPS, Render/Railway with a privileged-capable plan):
   `docker build -f deploy/sandbox/Dockerfile -t hp-sandbox . && docker run -d --cap-add=SYS_ADMIN --security-opt seccomp=unconfined --memory=1g --pids-limit=300 -e SANDBOX_TOKEN=<long random> -p 8099:8099 hp-sandbox`
   Put it behind HTTPS (the platform's TLS). Do not give the container any secret except SANDBOX_TOKEN.
2. In the Vercel project of the site add: `HYPER_SANDBOX_URL=https://<worker host>` and `HYPER_SANDBOX_TOKEN=<same token>` (server-side only; never sent to the browser or into scanned pages), then redeploy.
3. Check: `GET https://<worker host>/health` -> {"ok": true}; scan a page: the content report shows "التحليل الديناميكي ... خادم Sandbox منفصل".
