# Weak Vault

Password-manager-style OXCODE CTF challenge.

## Deploy on Render using Blueprint

1. Push the contents of this `player/` directory to a GitHub repository.
2. In Render, choose **New → Blueprint**.
3. Connect the repository containing `render.yaml`.
4. Review the `weak-vault` web service and apply the Blueprint.
5. When prompted for `FLAG`, enter the event's flag, for example:

   `OXCODE{WEAK_VAULT_MINUTE_HASH_XOR_KEY}`

6. Wait for the Docker build and deployment to finish.
7. Open the generated `onrender.com` URL and verify `/health` returns:

   `{"service":"weak-vault","status":"ok"}`

Render generates `SESSION_SECRET` and `AES_DECOY_SECRET` automatically.

## Important hosting behavior

- This challenge uses SQLite and the Render free service filesystem is ephemeral. The database can reset when the service is redeployed, restarted, or its instance is replaced. That is acceptable for a disposable CTF challenge, but reset/retest the challenge after deployment.
- The service uses one Gunicorn worker to avoid simultaneous SQLite first-run seeding races.
- Render free web services may spin down after inactivity; the first request after idle may take time.
- Do not add a persistent disk unless you specifically want persistent challenge state and have checked the current plan and billing requirements.

## Run locally

```bash
docker compose up --build
```

Open `http://localhost:5000`.

## Challenge features

- Registration and login
- Account recovery workflow
- Secure-note preview
- XOR-protected note blob
- AES-GCM decoy archive field

The full source is intentionally supplied to participants. Test only the challenge instance.

Flag format: `OXCODE{...}`
