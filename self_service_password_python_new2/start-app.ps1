# Start script for the Flask app (keeps secrets in .env)
# Usage: run in PowerShell from project root:  .\start-app.ps1

# If you use .env (python-dotenv will load it when app.py runs), no need to set vars here.
# Create a local `.env` (from `.env.example`) and paste your real credentials there.

# Optional: set temporary env vars here instead of creating .env (uncomment and edit):
# $env:SMTP_SERVER   = "smtp.gmail.com"
# $env:SMTP_PORT     = "587"
# $env:SMTP_USER     = "your@gmail.com"
# $env:SMTP_PASSWORD = "PASTE_YOUR_16_CHAR_APP_PASSWORD_WITHOUT_SPACES"
# $env:FROM_EMAIL    = "your@gmail.com"
# $env:SMTP_USE_TLS  = "true"

# Start the app
C:/Users/Micro_Soft/AppData/Local/Programs/Python/Python313/python.exe app.py
