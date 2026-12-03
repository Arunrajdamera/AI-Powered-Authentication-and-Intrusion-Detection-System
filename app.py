import logging
from logging.handlers import RotatingFileHandler

from flask import Flask
from sqlalchemy.exc import IntegrityError

from config import Config
from extensions import db, login_manager, csrf, limiter




def create_app(config_class: type[Config] = Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_class)

    for folder_key in ("DATABASE_DIR", "LOG_DIR", "REPORT_DIR", "ML_DIR"):
        app.config[folder_key].mkdir(parents=True, exist_ok=True)

    _configure_logging(app)

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    login_manager.login_view = "auth.login"
    login_manager.login_message_category = "warning"

    from models.user import User

    @login_manager.user_loader
    def load_user(user_id: str) -> User | None:
        if not user_id.isdigit():
            return None
        return db.session.get(User, int(user_id))

    from routes.admin import admin_bp
    from routes.auth import auth_bp
    from routes.main import main_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(main_bp)
    app.register_blueprint(admin_bp, url_prefix="/admin")

    with app.app_context():
        db.create_all()
        _bootstrap_admin(app)

    return app


def _bootstrap_admin(app: Flask) -> None:
    """Create an administrator at the configured address if it is unused."""
    if not app.config.get("BOOTSTRAP_ADMIN"):
        return

    from models.user import Role, User
    from routes.auth import PASSWORD_RE, _valid_email
    from services.security_service import SecurityService

    email = app.config.get("ADMIN_EMAIL", "")
    password = app.config.get("ADMIN_PASSWORD", "")
    if len(email) > 255 or not _valid_email(email) or not PASSWORD_RE.fullmatch(password):
        app.logger.warning("Admin bootstrap skipped. Set a valid ADMIN_EMAIL and a strong ADMIN_PASSWORD.")
        return

    secret_key = app.config.get("SECRET_KEY") or ""
    if len(secret_key) < 32 or secret_key == "replace-with-a-strong-random-secret-key":
        app.logger.warning("Admin bootstrap skipped. Set a randomly generated SECRET_KEY of at least 32 characters.")
        return

    for attempt in range(2):
        existing_user = User.query.filter_by(email=email).first()
        if existing_user is not None:
            if not existing_user.is_admin():
                app.logger.warning("Admin bootstrap skipped. The address is already registered to another role.")
            return

        admin_role = Role.query.filter_by(name="admin").first()
        if admin_role is None:
            admin_role = Role(name="admin", description="Security administrator with full SIEM access")

        admin = User(email=email, role=admin_role)
        admin.set_password(password)
        db.session.add(admin)

        try:
            db.session.flush()
            SecurityService.audit(None, "BOOTSTRAP_ADMIN", "User", str(admin.id), "Created deployment administrator.")
            db.session.commit()
        except IntegrityError:
            # Another worker may have inserted the role or account first.
            db.session.rollback()
            if attempt:
                raise
        else:
            app.logger.info("Deployment administrator bootstrap completed.")
            return


def _configure_logging(app: Flask) -> None:
    log_path = app.config["LOG_DIR"] / "app.log"
    handler = RotatingFileHandler(log_path, maxBytes=1_000_000, backupCount=5)
    handler.setLevel(logging.INFO)
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s")
    )
    for existing_handler in list(app.logger.handlers):
        app.logger.removeHandler(existing_handler)
        existing_handler.close()
    app.logger.addHandler(handler)
    if app.config.get("LOG_TO_CONSOLE", True):
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO)
        console_handler.setFormatter(handler.formatter)
        app.logger.addHandler(console_handler)
    app.logger.setLevel(logging.INFO)


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)

