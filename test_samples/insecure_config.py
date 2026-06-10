"""
AI-generated configuration for production deployment.
Contains hardcoded credentials, disabled security controls, and debug settings
that should never appear in production configuration files.
"""

# AWS Credentials
AWS_ACCESS_KEY_ID = "AKIAI44QH8DHBEXAMPLE2"
AWS_SECRET_ACCESS_KEY = "je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY02"

# Database Configuration
DATABASE_CONFIG = {
    "host": "db.production.internal",
    "port": 5432,
    "user": "admin",
    "password": "Pr0duction_P@ssw0rd_2026!",
    "database": "app_production",
}

REDIS_URL = "redis://default:r3d1s_s3cr3t_p4ss@cache.production:6379/0"
MONGO_URI = "mongodb://app_user:M0ng0Pr0dP4ss!@mongo.production:27017/main"

# Application Settings
DEBUG = True
SECRET_KEY = "django-insecure-production-key-that-should-never-be-committed"

# SSL Configuration (DANGEROUSLY DISABLED)
VERIFY_SSL = False

# Third-party API Keys
GOOGLE_API_KEY = "AIzaSyCdefghijklmnopqrstuvwxyz12345678"
STRIPE_SECRET = "sk_live_9876543210abcdefghijklmnopqrstu"

# Internal API endpoints (over plain HTTP)
AUTH_SERVICE_URL = "http://auth.internal/api/token/refresh"
PAYMENT_GATEWAY = "http://payments.internal/api/charge"
