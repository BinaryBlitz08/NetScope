from __future__ import annotations
import os
from flask import Flask
from flask_cors import CORS
from flask_socketio import SocketIO

socketio = SocketIO(
    cors_allowed_origins="*",
    async_mode="eventlet",
    logger=False,
    engineio_logger=False,
)

def create_app(registry, topology) -> Flask:
    app = Flask(
        __name__,
        static_folder=os.path.join(os.path.dirname(__file__), "..", "frontend"),
        static_url_path="",
    )
    app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "cn-project-dev-secret")

    CORS(app, resources={r"/api/*": {"origins": "*"}})

    socketio.init_app(app)

    app.config["REGISTRY"] = registry
    app.config["TOPOLOGY"] = topology

    from server.routes import api_bp
    app.register_blueprint(api_bp, url_prefix="/api")

    import server.events

    @app.route("/")
    def index():
        try:
            return app.send_static_file("index.html")
        except Exception:
            return (
                "<h2>Network Dashboard — API is running.</h2>"
                "<p>Frontend not yet built. "
                "Use <a href='/api/devices'>/api/devices</a> to inspect data.</p>"
            )

    return app
