"""WSGI entrypoint for the Voscus Core Flask app."""

from src.voscus.app import create_app

app = create_app()

