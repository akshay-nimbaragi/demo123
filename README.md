# Aquawatch — Lake & Water Quality Monitoring

A lightweight Flask app for community water observations. Members can register, upload a lake photo, identify the concern they observed, and follow an administrator's review. Administrators can review reports, update their status and leave a note, pause accounts, and delete reports or member accounts.

## Requirements

- Python 3.9+
- pip

## Run locally

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
flask --app app run --debug
```

Open <http://127.0.0.1:5000> and create a community member account.

In another terminal, create an administrator account:

```powershell
.\.venv\Scripts\Activate.ps1
flask --app app create-admin
```

The command prompts for the administrator email, name, and password. Admin registration is not available on the public sign-up form.

## Configuration

Set these environment variables before starting the app:

- `AQUAWATCH_SECRET_KEY` — persistent, random secret for session signing.
- `AQUAWATCH_DATABASE` — optional SQLite database path; defaults to `instance/aquawatch.sqlite3`.
- `AQUAWATCH_HTTPS=true` — enables secure session cookies when served over HTTPS.
- `FLASK_DEBUG=true` — enables Flask debug mode for local development only.

Uploaded images are validated, resized, and re-encoded as JPEGs in `instance/uploads`. They are served only to the report's owner and administrators. The app accepts JPG, PNG, and WebP files up to 8 MB.

## Observation and review

Aquawatch records the concern selected by the person submitting the report; it does not automatically diagnose water quality or detect litter from pixels. Administrators inspect the uploaded photo, update the review status, and can leave a note visible to the reporter. This keeps observations and verified findings distinct.

Use a production WSGI server and set a persistent secret key for deployment. Back up the SQLite database and `instance/uploads` together.
