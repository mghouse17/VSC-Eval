"""Application factory for Voscus Core."""

from flask import Flask

from voscus.config import Config
from voscus.routes.health import health_blueprint


def create_app(config_object: type[Config] = Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_object)
    app.register_blueprint(health_blueprint)
    return app

