"""Application factory for Voscus Core."""

from flask import Flask

from voscus.config import Config
from voscus.policy_provider import PolicyProvider
from voscus.routes.admin import admin_blueprint
from voscus.routes.decisions import decisions_blueprint
from voscus.routes.health import health_blueprint


def create_app(config_object: type[Config] = Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_object)
    provider = PolicyProvider.from_file(app.config["VOSCUS_POLICY_PATH"])
    app.config["VOSCUS_POLICY_PROVIDER"] = provider
    app.config["VOSCUS_POLICY_SET"] = provider.get()
    app.register_blueprint(health_blueprint)
    app.register_blueprint(decisions_blueprint)
    app.register_blueprint(admin_blueprint)
    return app
