import logging
from client.ui.cli import run_cli

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [İSTEMCİ] %(levelname)s: %(message)s",
    datefmt="%H:%M:%S",
)

if __name__ == "__main__":
    run_cli()