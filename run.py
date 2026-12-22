"""Entry point: `flask --app run init-db`, then `python run.py`."""
from dms import create_app

app = create_app()

if __name__ == "__main__":
    # Debug is always off; bind to localhost only.
    app.run(host="127.0.0.1", port=5000, debug=False)
