"""Security Agent application package."""

# Single source of truth for the application version. Packaging metadata
# (pyproject.toml) derives from this value; the production image tag
# (compose.production.yaml) must match it.
__version__ = "1.1.3"
