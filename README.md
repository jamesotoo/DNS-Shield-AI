# DNS Shield AI

AI-powered DNS spoofing detection and SOC dashboard.

## Run locally

```bash
pip install -r requirements.txt
python app.py
# → http://localhost:5000
# Login: admin / dns@secure2024
```

## Deploy to Render (free)

1. Push this folder to a GitHub repo
2. Go to render.com → New Web Service → connect your repo
3. Render auto-detects the Procfile
4. Add environment variables:
   - `SECRET_KEY` = any long random string
   - `ADMIN_PASS` = your chosen password
   - `OPENROUTER_API_KEY` = your key from openrouter.ai (optional)
5. Deploy ✓

## Deploy with Docker

```bash
docker build -t dns-shield .
docker run -p 5000:5000 -e ADMIN_PASS=mypassword dns-shield
```

## Environment variables

| Variable | Default | Description |
|---|---|---|
| `SECRET_KEY` | auto | Flask session secret |
| `ADMIN_USER` | `admin` | Login username |
| `ADMIN_PASS` | `dns@secure2024` | Login password |
| `OPENROUTER_API_KEY` | — | AI analysis (optional) |

## Structure

```
dns-shield/
├── app.py          ← entire backend (Flask + DB + AI + detection)
├── requirements.txt
├── Procfile        ← gunicorn start command
├── Dockerfile
├── templates/      ← 11 HTML pages (all extend base.html)
├── static/
│   ├── css/main.css
│   └── js/main.js
└── database/       ← dns.db auto-created on first run
```
