# Proof-of-Reality Core Engine (Week 4 — Production Ready)

Includes dynamic public URL resolution, `.gitignore`, `Procfile`, and `render.yaml` for live deployment.

## Option A: Instant Live Link from Your PC (Fastest Test)
1. Start the server: `python -m uvicorn app.main:app --host 0.0.0.0 --port 8000`
2. Open a second terminal and run Cloudflare Quick Tunnel (`cloudflared tunnel --url http://localhost:8000`) to get a live `https://....trycloudflare.com` URL immediately.

## Option B: Permanent Free Hosting (GitHub + Render)
1. Push this folder to a GitHub repository.
2. Create a free Web Service on Render connected to that repo (it auto-detects `render.yaml`).
3. Your Proof-of-Reality site will be live 24/7 at `https://your-app.onrender.com`.
