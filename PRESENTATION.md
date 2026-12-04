# CloudGuard AI - Project Presentation Guide

## Project in one sentence

CloudGuard AI is a web-based container security workspace that checks Dockerfiles and Docker Compose manifests against CIS Docker Benchmark controls, explains the risks it finds, and helps produce a hardened configuration.

## The problem

Container configuration can accidentally grant excessive privileges, run as root, expose unnecessary ports, use mutable image tags, or contain unsafe build instructions. These issues can be difficult to spot during routine development and can create avoidable risk in production.

## What the project does

- Accepts Dockerfiles and Docker Compose YAML through the editor, file picker, or drag-and-drop (uploads are limited to 1 MB).
- Runs local rule-based checks and presents findings by severity, with rule IDs and remediation suggestions.
- Calculates a CIS-oriented score and grade.
- Offers a hardened configuration using the configured Gemini AI service when available, with a local fallback.
- Shows the before-and-after configuration and score change.
- Optionally checks running containers through the local Docker daemon.
- Keeps audit history locally and provides JSON and CSV exports.

## Suggested live demonstration

1. Start the application and open `http://localhost:3000`.
2. Select **Dockerfile** and choose **Load Vulnerable Sample** (or upload `samples/Dockerfile.vuln`).
3. Click **Run CIS Audit**. Point out the score, severity totals, and individual rule findings.
4. Click **AI Self-Heal**. Review the explanations and side-by-side changes; download the hardened file if useful.
5. Open **Analytics & History** to show persisted audit records and report exports.
6. If Docker is running locally, open **Live Containers** and run a runtime scan.

For a short presentation, steps 2-5 demonstrate the main workflow without requiring a Docker daemon or an AI API key.

## Short presentation script

> CloudGuard AI helps developers catch container configuration risks before deployment. I can load or upload a Dockerfile or Compose file, run a CIS-based audit, and see prioritized findings with practical recommendations. The self-heal workflow proposes a hardened version and makes the changes reviewable in a side-by-side diff. Results are saved locally so teams can review trends and export the audit data. The project also includes an optional live Docker runtime scan.

## Running the project

Requirements: Node.js and npm. Docker Desktop or a Docker daemon is only needed for the live-container feature.

```powershell
npm install
npm start
```

Open `http://localhost:3000`. To enable Gemini-backed remediation, provide a valid `GEMINI_API_KEY` in the local environment. Without it, the project uses its rule-based remediation fallback. Do not commit API keys.

Run the verification suite with:

```powershell
npm test
```

## Deploying the website

The GitHub Pages workflow in `.github/workflows/deploy-pages.yml` publishes the static frontend from `public/`. Push the repository to GitHub, then select **Settings → Pages → Build and deployment → GitHub Actions**. The workflow deploys on pushes to `main` or `master` and can also be started manually from the Actions tab. Repository-relative asset URLs allow the site to load from a project URL such as `https://<owner>.github.io/<repository>/`.

### Deploying the full app on Render

Create a Render Blueprint from the repository using the included `render.yaml`, or create a Node.js web service with the repository root as its root directory, `npm ci` as the build command, and `npm start` as the start command. Render supplies `PORT` automatically; the app serves `public/` and its `/api/...` endpoints from that same service. The health check is `/api/health`.

Environment variables:

- `PORT`: supplied by Render; do not set a fixed port.
- `GEMINI_API_KEY`: optional. Set this in the Render dashboard to enable Gemini-backed remediation; without it, the rule-based fallback remains available.
- `CORS_ORIGIN`: optional. Only needed when the frontend is hosted on another origin, such as GitHub Pages. Set it to the exact origin (for example, `https://<owner>.github.io`) in the Render dashboard. When using the frontend served by the same Render service, no CORS setting is needed.

GitHub Pages cannot run the Node.js API. If you keep the frontend on Pages, set `window.CLOUDGUARD_API_BASE_URL` in `public/index.html` to the Render service origin and configure `CORS_ORIGIN` as above. Render's local filesystem is ephemeral by default, so persisted audit history in `data/scans.json` may not survive restarts or redeploys; use persistent storage if history must be retained. Live-container scanning also requires the deployed host to have access to a Docker daemon.

## How it is organized

- `server.js` serves the static frontend and mounts the API.
- `public/index.html`, `public/styles.css`, and `public/app.js` provide the interface, styling, and browser behavior.
- `routes/api.js` exposes health, scan, remediation, runtime, and history endpoints.
- `scanner/` contains Dockerfile, Compose, runtime, and scoring logic.
- `services/` contains remediation and local scan-history storage.
- `samples/` contains intentionally vulnerable example configurations for demonstrations.
- `tests/verify.js` exercises the main API and scanner workflows.

## Important scope notes

- The static checks are intended as an educational and development aid, not a replacement for a full security review or a guarantee of compliance.
- AI-generated remediation should be reviewed and tested before use.
- Runtime scanning requires access to the local Docker daemon; it does not scan remote infrastructure.
- Audit history is stored locally in `data/scans.json`.
