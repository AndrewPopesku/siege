"""Entry point for the Siege backend server."""

import logging
import uvicorn
from dotenv import load_dotenv

load_dotenv()
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")


def main():
    print("\n  SIEGE - Security Scanner API")
    print("  http://127.0.0.1:8000\n")
    uvicorn.run("siege.server:app", host="127.0.0.1", port=8000, reload=True)


if __name__ == "__main__":
    main()
