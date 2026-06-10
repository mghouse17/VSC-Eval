"""WSGI entrypoint for the Voscus Core Flask app."""

from voscus.app import create_app

app = create_app()

