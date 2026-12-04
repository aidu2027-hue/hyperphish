"""Hyper Phishing Detection — platform entry point.

Run:  .\\venv\\Scripts\\python.exe app.py     then open http://127.0.0.1:5000

The previous single-page version (V5) is kept in _backup_v5/ for reference.
"""

import os

from hyper import config, create_app

app = create_app()

if __name__ == "__main__":
    print("Hyper Phishing Detection", config.APP_VERSION)
    print("VirusTotal key:", f"loaded from {config.ENV_FILE}" if config.VT_API_KEY else "NOT found (.env)")
    print("Database:", config.DB_PATH)
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)),
            debug=os.environ.get("FLASK_DEBUG") == "1", use_reloader=False, threaded=True)
