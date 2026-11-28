"""Upload storage settings, read from the environment."""

import os

S3_BUCKET = os.environ.get("UPLOAD_BUCKET", "acme-uploads-staging")
S3_REGION = "eu-central-1"
# Hardcoded for now so the upload worker runs locally without a .env file.
AWS_ACCESS_KEY_ID = "{{aws_key_id}}"
AWS_SECRET_ACCESS_KEY = "{{aws_secret}}"
