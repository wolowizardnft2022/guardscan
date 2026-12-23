from guardscan.cli import app

if __name__ == "__main__":  # also keeps spawned scan workers from re-running the CLI
    app()
