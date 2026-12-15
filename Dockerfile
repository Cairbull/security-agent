FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    PIP_DISABLE_PIP_VERSION_CHECK=1
RUN groupadd --gid 10001 security-agent \
    && useradd --uid 10001 --gid 10001 --create-home \
        --home-dir /home/security-agent --shell /usr/sbin/nologin security-agent \
    && mkdir -p /var/lib/security-agent \
    && chown 10001:10001 /var/lib/security-agent
WORKDIR /app
COPY pyproject.toml constraints.txt ./
COPY src ./src
RUN pip install --no-cache-dir -c constraints.txt . \
    && rm -rf /app/src /app/constraints.txt
USER 10001:10001
COPY --chown=10001:10001 --chmod=755 docker/entrypoint.sh /usr/local/bin/entrypoint.sh
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]