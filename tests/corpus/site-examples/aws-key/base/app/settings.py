"""Upload storage settings, read from the environment."""

import os

S3_BUCKET = os.environ.get("UPLOAD_BUCKET", "acme-uploads-staging")
S3_REGION = "eu-central-1"
AWS_ACCESS_KEY_ID = os.environ["AWS_ACCESS_KEY_ID"]
AWS_SECRET_ACCESS_KEY = os.environ["AWS_SECRET_ACCESS_KEY"]
